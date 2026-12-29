import Foundation
import Darwin
import Capacitor
import Security
import CryptoKit
import Network

/// 精确证书指纹白名单：只信任 frp-act.com 的这张自签证书，其它一律拒绝。
enum FrpCertPinning {
    static let trustedHost = "frp-act.com"
    // SakuraFrp Automatic TLS sn.776466882 (DNS: frp-act.com)
    // SHA-256(DER) = b371ec27c430caaf7b20f4bb3f342c41d6f098ba86cf6c0f5ee66abe82f5b8e2
    // 有效期: 2026-06-12 ~ 2027-06-12；证书更换后需同步更新此常量
    static let trustedCertDER = "MIIDODCCAiCgAwIBAgIELkfxwjANBgkqhkiG9w0BAQsFADBQMQswCQYDVQQGEwJDTjEtMCsGA1UEAxMkU2FrdXJhRnJwIEF1dG9tYXRpYyBUTFMgc24uNzc2NDY2ODgyMRIwEAYDVQQFEwk3NzY0NjY4ODIwHhcNMjYwNjEyMTUyMDI1WhcNMjcwNjEyMTUyMDI1WjBQMQswCQYDVQQGEwJDTjEtMCsGA1UEAxMkU2FrdXJhRnJwIEF1dG9tYXRpYyBUTFMgc24uNzc2NDY2ODgyMRIwEAYDVQQFEwk3NzY0NjY4ODIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC+nSCZVUnw0t/AGK8qgP4VipP3Jvv3AsA/L/H6fNZq6uxYXAWnHhEbpsKlKaDPbv5yzz6nZngfbHlUv54dTE6n1Irfbvbe3Md/K0FEkfyAVQ25HyzE14/OLDyn/I0eY5aVHS/PPCnWYJmgfzcYoQ3UA0EDbixXzkCBCImJmoEqVJtKFs0koRE/M2CKKjElhCGfTqZvJiUYmKP4X0CUAAKdyvelkTkHcMHf6q9NPyn/Z3B/Colmnhgf5gJJTecrfx+iTUJdJ862lUH+Cgm9jIiS9KBsqYtx95hWV+Ri7NDIHwtwh5pR/XvEvYsbkImwhbKk/kqrACMqAhwgdu6G+iQVAgMBAAGjGjAYMBYGA1UdEQQPMA2CC2ZycC1hY3QuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQA4wtb4b04oUjrP93qggobP5uucjsUHSeJQSyi5qw5VA/MtRj0r6Qu0qQwpBj9o8r21986U5GpwlmWNmNNcVS5mnfWTi40ub5J/FScoeR2nZwF8UCoPhurcLYJwFVaNm5cQmiLdASz0VKR9pDlpqiTf+5pEKJJVT6ELIrcDd6+YkYc0roVb2DmcoILZKW3CXvlZaG+XnOEAb2ws7TwBvVAaxbItTFoYJpNI+XnBK/huUC5tdB0y6VE3bXP+KsXAnKfZUFrrEATzkBLFaFe4GTcHu62hUsgZqCiAuJXyJK8rrvQeyGi6UtcNB1DsBXoTc7OCkr6TQ3VUZnHEOP5LylFW"
    static let expectedDER = Data(base64Encoded: trustedCertDER) ?? Data()

    /// Network.framework 的底层 TLS 验证：指纹一致即放行，完全绕开 iOS 18.4+ 的 SecTrust 非 CA 证书限制。
    static func makeTLSOptions() -> NWProtocolTLS.Options {
        let tls = NWProtocolTLS.Options()
        let verifyQueue = DispatchQueue(label: "com.personal.diplus.tls.verify")
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions,
            { _, trustRef, complete in
                let trust = sec_trust_copy_ref(trustRef).takeRetainedValue()
                let expected = FrpCertPinning.expectedDER
                var matched = false
                for i in 0..<SecTrustGetCertificateCount(trust) {
                    if let cert = SecTrustGetCertificateAtIndex(trust, i),
                       (SecCertificateCopyData(cert) as Data) == expected {
                        matched = true
                        break
                    }
                }
                complete(matched)
            }, verifyQueue)
        return tls
    }

    /// WKWebView 证书挑战回调（双保险，主链路已改走本地代理）
    static func accept(_ challenge: URLAuthenticationChallenge,
                       completionHandler completion: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) -> Bool {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              space.host == trustedHost,
              challenge.previousFailureCount == 0,
              let trust = space.serverTrust,
              let leaf = SecTrustGetCertificateAtIndex(trust, 0),
              (SecCertificateCopyData(leaf) as Data) == expectedDER else {
            return false
        }
        SecTrustSetAnchorCertificates(trust, [leaf] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        var evalError: CFError?
        if !SecTrustEvaluateWithError(trust, &evalError),
           let exceptions = SecTrustCopyExceptions(trust) {
            SecTrustSetExceptions(trust, exceptions)
        }
        completion(.useCredential, URLCredential(trust: trust))
        return true
    }
}

/// 单个本地代理连接：解析 __dst，用 Network.framework 直连上游并按指纹校验 TLS，原始 HTTP 流透传。
private final class ProxyConnection: NSObject {
    private let clientFD: Int32
    private var upstream: NWConnection?
    private var wroteHeader = false
    private var pending = Data()
    private var finished = false
    private var timeoutItem: DispatchWorkItem?
    private var bodyLimit: Int? = nil
    private var bytesForwarded = 0
    private var rangeStart: Int? = nil
    private var rangeEnd: Int? = nil
    /// 客户端未带 Range 的 GET：改发 bytes=0- 探测真实大小，给客户端回 200+Content-Length，
    /// 让 WebKit 识别支持 Range，从而边下边播（moov 在文件尾的 MP4 才不会被整段拖完）。
    private var respond200 = false
    private let queue = DispatchQueue(label: "com.personal.diplus.proxy.conn")
    private var onFinish: ((ProxyConnection) -> Void)?

    /// 迪加 videoStream 的 Content-Range 有缺陷：带结尾的 Range（如 bytes=0-1）会被
    /// 上游把 total 镜像成 end+1（bytes 0-1/2），WebKit 视频播放器因此报
    /// MEDIA_ERR_SRC_NOT_SUPPORTED（错误码 4）。而开放式 Range（bytes=S-）会返回真实 total。
    /// 因此：只解析单段 "bytes=S-E" / "bytes=S-"，多段或其它形式原样透传。
    private static func parseSingleRange(_ value: String) -> (Int, Int?)? {
        let text = value.trimmingCharacters(in: .whitespaces).lowercased()
        guard text.hasPrefix("bytes=") else { return nil }
        let spec = text.dropFirst("bytes=".count)
        guard !spec.contains(",") else { return nil }
        let parts = spec.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, let start = Int(parts[0]), start >= 0 else { return nil }
        let endText = String(parts[1])
        guard endText.isEmpty || endText.allSatisfy({ $0.isNumber }) else { return nil }
        return (start, endText.isEmpty ? nil : Int(endText))
    }

    /// 从响应头行里解析 Content-Range 的 total（仅接受明确的数字，"*" 视为未知）。
    private static func contentRangeTotal(in lines: [String]) -> Int? {
        for line in lines {
            let lower = line.lowercased()
            guard lower.hasPrefix("content-range:") else { continue }
            guard let slash = lower.lastIndex(of: "/") else { continue }
            let value = lower[lower.index(after: slash)...].trimmingCharacters(in: .whitespaces)
            return Int(value)
        }
        return nil
    }

    init(clientFD: Int32, onFinish: @escaping (ProxyConnection) -> Void) {
        self.clientFD = clientFD
        self.onFinish = onFinish
        super.init()
    }

    func start() {
        guard let rawHeader = ProxyIO.readHeader(clientFD),
              let headerText = String(data: rawHeader, encoding: .utf8) else {
            finish()
            return
        }
        let lines = headerText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { finish(); return }
        let parts = requestLine.components(separatedBy: " ")
        guard parts.count >= 2 else { finish(); return }
        let method = parts[0].uppercased()
        let rawPath = parts[1]

        var reqHeaders: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = String(line[..<colon]).trimmingCharacters(in: .whitespaces).lowercased()
            let val = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            reqHeaders[key] = val
        }

        if method == "OPTIONS" {
            ProxyIO.writeAll(clientFD, "HTTP/1.1 204 No Content\r\n" +
                "Access-Control-Allow-Origin: *\r\n" +
                "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n" +
                "Access-Control-Allow-Headers: *\r\n" +
                "Content-Length: 0\r\nConnection: close\r\n\r\n")
            finish()
            return
        }

        guard let components = URLComponents(string: rawPath),
              let dstValue = components.queryItems?.first(where: { $0.name == "__dst" })?.value,
              let targetBase = URL(string: dstValue),
              let host = targetBase.host,
              targetBase.scheme == "https",
              host == FrpCertPinning.trustedHost,
              let port = targetBase.port.map({ UInt16($0) }),
              let nwPort = NWEndpoint.Port(rawValue: port) else {
            fail("invalid or untrusted __dst")
            return
        }

        var targetComponents = components
        targetComponents.queryItems = components.queryItems?.filter { $0.name != "__dst" }
        let targetPath = (targetComponents.percentEncodedPath.isEmpty ? "/" : targetComponents.percentEncodedPath) +
            (targetComponents.percentEncodedQuery.map { "?" + $0 } ?? "")

        var body = Data()
        if let len = Int(reqHeaders["content-length"] ?? ""), len > 0 {
            var one = UInt8(0)
            for _ in 0..<len {
                let n = recv(clientFD, &one, 1, 0)
                if n <= 0 { break }
                body.append(one)
            }
        }

        // Range 修复：客户端带结尾的 Range 会被上游镜像 total，改发开放式 Range 拿真实 total，
        // 响应头在 handleDownstream 里重写，body 按客户端请求的结尾截断。
        if let rangeValue = reqHeaders["range"], let parsed = ProxyConnection.parseSingleRange(rangeValue) {
            rangeStart = parsed.0
            rangeEnd = parsed.1
        } else if method == "GET" {
            rangeStart = 0
            rangeEnd = nil
            respond200 = true
        }

        let skip = ["host", "connection", "content-length", "accept-encoding", "origin", "proxy-connection", "keep-alive", "range"]
        var requestText = "\(method) \(targetPath) HTTP/1.1\r\nHost: \(host):\(port)\r\n"
        for (k, v) in reqHeaders where !skip.contains(k) {
            requestText += "\(k): \(v)\r\n"
        }
        if let start = rangeStart {
            requestText += "Range: bytes=\(start)-\r\n"
        }
        requestText += "Connection: close\r\n\r\n"
        let requestData = (requestText.data(using: .utf8) ?? Data()) + body

        let params = NWParameters(tls: FrpCertPinning.makeTLSOptions(), tcp: NWProtocolTCP.Options())
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        self.upstream = conn
        conn.stateUpdateHandler = { [weak self] state in
            if case .failed(let err) = state {
                self?.fail("TLS/connection failed: \(err.localizedDescription)")
            }
        }
        conn.start(queue: queue)

        let item = DispatchWorkItem { [weak self] in
            self?.fail("upstream timeout")
        }
        timeoutItem = item
        queue.asyncAfter(deadline: .now() + 25, execute: item)

        conn.send(content: requestData, completion: .contentProcessed { [weak self] err in
            if let err = err {
                self?.fail("send failed: \(err.localizedDescription)")
            }
        })
        receiveLoop(conn)
    }

    private func receiveLoop(_ conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self, !self.finished else { return }
            if let data = data, !data.isEmpty {
                self.handleDownstream(data)
            }
            if let error = error {
                self.fail("receive error: \(error.localizedDescription)")
                return
            }
            if isComplete {
                self.finish()
                return
            }
            self.receiveLoop(conn)
        }
    }

    private func handleDownstream(_ data: Data) {
        if !wroteHeader {
            pending.append(data)
            guard let range = pending.range(of: Data("\r\n\r\n".utf8)) else { return }
            var lines = (String(data: Data(pending.prefix(range.lowerBound)), encoding: .utf8) ?? "")
                .split(separator: "\r\n", omittingEmptySubsequences: false)
                .map { String($0) }
            // 移除上游 Connection / CORS 头（CORS 头统一在末尾重写），其余头原样保留
            lines = lines.filter {
                !$0.lowercased().hasPrefix("connection:") &&
                !$0.lowercased().hasPrefix("access-control-allow-origin:") &&
                !$0.lowercased().hasPrefix("access-control-allow-headers:")
            }

            // 上游 206 + 我们改发过开放式 Range 时，用上游返回的真实 total 重写响应：
            // - 客户端原本带了 Range：回 206，重写 Content-Range，按结尾截断 body，并声明 Accept-Ranges；
            // - 客户端没带 Range（respond200）：回 200 + Content-Length，剥掉 Content-Range，
            //   同样声明 Accept-Ranges，让播放器走 Range 渐进加载（边下边播）。
            // 解析失败或非 206 时原样透传，不做截断。
            bodyLimit = nil
            bytesForwarded = 0
            if let start = rangeStart {
                let statusCode = Int(lines.first?.split(separator: " ").dropFirst().first.map(String.init) ?? "") ?? 0
                if statusCode == 206, let total = ProxyConnection.contentRangeTotal(in: lines), total > start {
                    let hasChunked = lines.contains { $0.lowercased().hasPrefix("transfer-encoding:") && $0.lowercased().contains("chunked") }
                    if respond200 {
                        lines[0] = "HTTP/1.1 200 OK"
                        lines = lines.filter {
                            !$0.lowercased().hasPrefix("content-range:") &&
                            !$0.lowercased().hasPrefix("content-length:")
                        }
                        if !hasChunked {
                            lines.append("Content-Length: \(total)")
                        }
                        lines.append("Accept-Ranges: bytes")
                    } else {
                        let end = rangeEnd.map { min($0, total - 1) } ?? (total - 1)
                        lines = lines.filter { !$0.lowercased().hasPrefix("content-range:") }
                        lines.append("Content-Range: bytes \(start)-\(end)/\(total)")
                        lines.append("Accept-Ranges: bytes")
                        let upstreamLength = lines.compactMap { line -> Int? in
                            guard line.lowercased().hasPrefix("content-length:") else { return nil }
                            return Int(line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces))
                        }.first
                        if let requestedEnd = rangeEnd {
                            let limit = max(0, min(requestedEnd, total - 1) - start + 1)
                            // 仅在 body 有明确长度（非 chunked）时才截断，避免破坏分块编码
                            if !hasChunked {
                                bodyLimit = limit
                                lines = lines.filter { !$0.lowercased().hasPrefix("content-length:") }
                                lines.append("Content-Length: \(limit)")
                            }
                        } else if let upstreamLength = upstreamLength, !hasChunked {
                            // 开放式请求：上游 Content-Length 即剩余全长，确保与 total 一致
                            let expected = total - start
                            if upstreamLength != expected {
                                lines = lines.filter { !$0.lowercased().hasPrefix("content-length:") }
                                lines.append("Content-Length: \(expected)")
                            }
                        }
                    }
                } else if respond200 {
                    // 上游忽略了 Range（如 JSON 接口直接回 200）：原样透传即可，不声明 Accept-Ranges
                    respond200 = false
                }
            }

            let text = lines.joined(separator: "\r\n") +
                "\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: *\r\nConnection: close\r\n\r\n"
            let rest = Data(pending.suffix(from: range.upperBound))
            pending = Data()
            wroteHeader = true
            timeoutItem?.cancel()
            ProxyIO.writeAll(clientFD, text.data(using: .utf8) ?? Data())
            if !rest.isEmpty { writeBody(rest) }
        } else {
            writeBody(data)
        }
    }

    /// 透传 body，达到 bodyLimit 后主动关闭连接（响应已声明 Connection: close）。
    private func writeBody(_ data: Data) {
        guard let limit = bodyLimit else {
            ProxyIO.writeAll(clientFD, data)
            return
        }
        let remaining = limit - bytesForwarded
        if remaining <= 0 {
            finish()
            return
        }
        let slice = data.prefix(remaining)
        ProxyIO.writeAll(clientFD, Data(slice))
        bytesForwarded += slice.count
        if bytesForwarded >= limit {
            finish()
        }
    }

    private func fail(_ reason: String) {
        guard !finished else { return }
        if !wroteHeader {
            let body = ("Proxy error: " + reason).data(using: .utf8) ?? Data()
            ProxyIO.writeAll(clientFD, "HTTP/1.1 502 Bad Gateway\r\n" +
                "Content-Type: text/plain; charset=utf-8\r\n" +
                "Access-Control-Allow-Origin: *\r\n" +
                "Content-Length: \(body.count)\r\nConnection: close\r\n\r\n")
            ProxyIO.writeAll(clientFD, body)
        }
        finish()
    }

    private func finish() {
        guard !finished else { return }
        finished = true
        timeoutItem?.cancel()
        upstream?.cancel()
        close(clientFD)
        onFinish?(self)
    }
}

private enum ProxyIO {
    static func readHeader(_ fd: Int32) -> Data? {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        let terminator = Data("\r\n\r\n".utf8)
        while buffer.count < 65536 {
            let n = recv(fd, &chunk, chunk.count, 0)
            if n <= 0 { return nil }
            buffer.append(chunk, count: n)
            if let range = buffer.range(of: terminator) {
                return Data(buffer.prefix(range.lowerBound + terminator.count))
            }
        }
        return nil
    }

    static func writeAll(_ fd: Int32, _ text: String) {
        writeAll(fd, Data(text.utf8))
    }

    static func writeAll(_ fd: Int32, _ data: Data) {
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < data.count {
                let n = send(fd, base.advanced(by: offset), data.count - offset, 0)
                if n <= 0 { break }
                offset += n
            }
        }
    }
}

/// 127.0.0.1 上的轻量 HTTP 转发服务，使 WKWebView 的 fetch / video 不接触自签证书。
final class LocalProxyServer {
    static let shared = LocalProxyServer()
    private var listenFD: Int32 = -1
    private var actualPort: UInt16 = 0
    private var active: Set<ProxyConnection> = []
    private let queue = DispatchQueue(label: "com.personal.diplus.proxy", attributes: .concurrent)
    private let lock = NSLock()

    func start() -> UInt16 {
        lock.lock()
        defer { lock.unlock() }
        if listenFD >= 0 { return actualPort }

        for candidate in UInt16(18988)...UInt16(18998) {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { continue }
            var nosig: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout<Int32>.size))
            var reuse: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = candidate.bigEndian
            addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
            let ok = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
                }
            }
            if ok && listen(fd, 32) == 0 {
                listenFD = fd
                actualPort = candidate
                queue.async { [weak self] in self?.acceptLoop(fd) }
                return candidate
            }
            close(fd)
        }
        return 0
    }

    private func acceptLoop(_ fd: Int32) {
        while true {
            let client = accept(fd, nil, nil)
            if client < 0 { continue }
            var nosig: Int32 = 1
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout<Int32>.size))
            let conn = ProxyConnection(clientFD: client) { [weak self] finished in
                guard let self = self else { return }
                self.lock.lock()
                self.active.remove(finished)
                self.lock.unlock()
            }
            lock.lock()
            active.insert(conn)
            lock.unlock()
            queue.async { conn.start() }
        }
    }
}

/// Capacitor 插件：暴露本地代理端口，同时保留 WKWebView 证书回调作为双保险。
@objc(FrpCertTrustPlugin)
class FrpCertTrustPlugin: CAPPlugin, CAPBridgedPlugin {
    let identifier = "FrpCertTrustPlugin"
    let jsName = "FrpCertTrust"
    let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(#selector(getProxyPort(_:)), returnType: .promise)
    ]

    @objc(getProxyPort:)
    func getProxyPort(_ call: CAPPluginCall) {
        call.resolve(["port": LocalProxyServer.shared.start()])
    }

    @objc override func handleWKWebViewURLAuthenticationChallenge(
        _ challenge: URLAuthenticationChallenge,
        completionHandler completion: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) -> Bool {
        return FrpCertPinning.accept(challenge, completionHandler: completion)
    }
}

class ViewController: CAPBridgeViewController {
    override func capacitorDidLoad() {
        // 让 WebView 铺满全屏，背景色与前端 --bg (#f2f2f7) 一致，避免留白
        let bg = UIColor(red: 242/255, green: 242/255, blue: 247/255, alpha: 1)
        webView?.backgroundColor = bg
        webView?.scrollView.backgroundColor = bg
        webView?.scrollView.contentInsetAdjustmentBehavior = .never
        view.backgroundColor = bg
        _ = LocalProxyServer.shared.start()
        bridge?.registerPluginInstance(FrpCertTrustPlugin())
    }
}
