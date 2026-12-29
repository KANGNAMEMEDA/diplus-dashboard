import Foundation
import Darwin
import Capacitor
import Security
import CryptoKit

/// 精确证书指纹白名单：只信任 frp-act.com 的这张自签证书，其它域名一律拒绝。
enum FrpCertPinning {
    static let trustedHost = "frp-act.com"
    // SakuraFrp Automatic TLS sn.776466882 (DNS: frp-act.com)
    // SHA-256(DER) = b371ec27c430caaf7b20f4bb3f342c41d6f098ba86cf6c0f5ee66abe82f5b8e2
    // 有效期: 2026-06-12 ~ 2027-06-12；证书更换后需同步更新此常量
    static let trustedCertDER = "MIIDODCCAiCgAwIBAgIELkfxwjANBgkqhkiG9w0BAQsFADBQMQswCQYDVQQGEwJDTjEtMCsGA1UEAxMkU2FrdXJhRnJwIEF1dG9tYXRpYyBUTFMgc24uNzc2NDY2ODgyMRIwEAYDVQQFEwk3NzY0NjY4ODIwHhcNMjYwNjEyMTUyMDI1WhcNMjcwNjEyMTUyMDI1WjBQMQswCQYDVQQGEwJDTjEtMCsGA1UEAxMkU2FrdXJhRnJwIEF1dG9tYXRpYyBUTFMgc24uNzc2NDY2ODgyMRIwEAYDVQQFEwk3NzY0NjY4ODIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC+nSCZVUnw0t/AGK8qgP4VipP3Jvv3AsA/L/H6fNZq6uxYXAWnHhEbpsKlKaDPbv5yzz6nZngfbHlUv54dTE6n1Irfbvbe3Md/K0FEkfyAVQ25HyzE14/OLDyn/I0eY5aVHS/PPCnWYJmgfzcYoQ3UA0EDbixXzkCBCImJmoEqVJtKFs0koRE/M2CKKjElhCGfTqZvJiUYmKP4X0CUAAKdyvelkTkHcMHf6q9NPyn/Z3B/Colmnhgf5gJJTecrfx+iTUJdJ862lUH+Cgm9jIiS9KBsqYtx95hWV+Ri7NDIHwtwh5pR/XvEvYsbkImwhbKk/kqrACMqAhwgdu6G+iQVAgMBAAGjGjAYMBYGA1UdEQQPMA2CC2ZycC1hY3QuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQA4wtb4b04oUjrP93qggobP5uucjsUHSeJQSyi5qw5VA/MtRj0r6Qu0qQwpBj9o8r21986U5GpwlmWNmNNcVS5mnfWTi40ub5J/FScoeR2nZwF8UCoPhurcLYJwFVaNm5cQmiLdASz0VKR9pDlpqiTf+5pEKJJVT6ELIrcDd6+YkYc0roVb2DmcoILZKW3CXvlZaG+XnOEAb2ws7TwBvVAaxbItTFoYJpNI+XnBK/huUC5tdB0y6VE3bXP+KsXAnKfZUFrrEATzkBLFaFe4GTcHu62hUsgZqCiAuJXyJK8rrvQeyGi6UtcNB1DsBXoTc7OCkr6TQ3VUZnHEOP5LylFW"

    static func accept(_ challenge: URLAuthenticationChallenge,
                       completionHandler completion: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void,
                       onReject: ((String) -> Void)? = nil,
                       onNote: ((String) -> Void)? = nil) -> Bool {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            onReject?("authMethod=\(space.authenticationMethod)")
            return false
        }
        guard let trust = space.serverTrust else {
            onReject?("no serverTrust")
            return false
        }
        guard space.host == trustedHost else {
            onReject?("host=\(space.host) not allowed")
            return false
        }
        guard challenge.previousFailureCount == 0 else {
            onReject?("previousFailureCount=\(challenge.previousFailureCount)")
            return false
        }
        guard let leaf = SecTrustGetCertificateAtIndex(trust, 0),
              let expectedDER = Data(base64Encoded: trustedCertDER) else {
            onReject?("no leaf certificate")
            return false
        }
        let actualDER = SecCertificateCopyData(leaf) as Data
        guard actualDER == expectedDER else {
            onReject?("cert DER mismatch, sha256=\(SHA256.hash(data: actualDER).map { String(format: "%02x", $0) }.joined())")
            return false
        }

        // 指纹已逐字节匹配，证书身份已确认；设为唯一信任锚点并附加例外以兼容 iOS 18.4+ 收紧策略
        SecTrustSetAnchorCertificates(trust, [leaf] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)

        var evalError: CFError?
        if !SecTrustEvaluateWithError(trust, &evalError) {
            let reason = evalError.map { CFErrorCopyDescription($0) as String? } ?? nil
            onNote?("eval failed: \(reason ?? "unknown"), retry with exceptions")
            if let exceptions = SecTrustCopyExceptions(trust) {
                SecTrustSetExceptions(trust, exceptions)
                var retryError: CFError?
                if !SecTrustEvaluateWithError(trust, &retryError) {
                    let retryReason = retryError.map { CFErrorCopyDescription($0) as String? } ?? nil
                    onNote?("eval after exceptions failed: \(retryReason ?? "unknown")")
                }
            } else {
                onNote?("SecTrustCopyExceptions returned nil")
            }
        }

        completion(.useCredential, URLCredential(trust: trust))
        return true
    }
}

/// 单个本地代理连接：解析前端请求里的 __dst，转发到真实地址并流式回传响应。
private final class ProxyConnection: NSObject, URLSessionDelegate, URLSessionDataDelegate {
    private let clientFD: Int32
    private var session: URLSession?
    private var wroteHeader = false
    private var tlsNote = ""
    private var onFinish: ((ProxyConnection) -> Void)?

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
              let targetBase = URL(string: dstValue) else {
            ProxyIO.writeAll(clientFD, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            finish()
            return
        }

        var targetComponents = components
        targetComponents.queryItems = components.queryItems?.filter { $0.name != "__dst" }
        guard let targetURL = targetComponents.url(relativeTo: targetBase)?.absoluteURL else {
            ProxyIO.writeAll(clientFD, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            finish()
            return
        }

        var request = URLRequest(url: targetURL)
        request.httpMethod = method
        request.timeoutInterval = 20
        let skip = ["host", "connection", "content-length", "accept-encoding", "origin"]
        for (k, v) in reqHeaders where !skip.contains(k) {
            request.setValue(v, forHTTPHeaderField: k)
        }

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 120
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        self.session = session
        session.dataTask(with: request).resume()
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if FrpCertPinning.accept(challenge, completionHandler: completionHandler,
                                 onReject: { [weak self] in self?.tlsNote = "TLS pin rejected: " + $0 },
                                 onNote: { [weak self] in self?.tlsNote = $0 }) {
            return
        }
        completionHandler(.rejectProtectionSpace, nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let http = response as? HTTPURLResponse
        let code = http?.statusCode ?? 200
        var header = "HTTP/1.1 \(code) \(HTTPURLResponse.localizedString(forStatusCode: code))\r\n"
        var hasContentType = false
        for (rawKey, rawVal) in http?.allHeaderFields ?? [:] {
            guard let key = rawKey as? String, let val = rawVal as? String else { continue }
            let lower = key.lowercased()
            if ["transfer-encoding", "connection", "content-encoding", "access-control-allow-origin"].contains(lower) {
                continue
            }
            if lower == "content-type" { hasContentType = true }
            header += "\(key): \(val)\r\n"
        }
        if !hasContentType { header += "Content-Type: application/octet-stream\r\n" }
        header += "Access-Control-Allow-Origin: *\r\n" +
                  "Access-Control-Allow-Headers: *\r\n" +
                  "Connection: close\r\n\r\n"
        wroteHeader = true
        ProxyIO.writeAll(clientFD, header)
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        ProxyIO.writeAll(clientFD, data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if !wroteHeader {
            let nsErr = error as NSError?
            let msg = error?.localizedDescription ?? "Upstream error"
            let code = nsErr?.code ?? 0
            let domain = nsErr?.domain ?? "NSURLErrorDomain"
            var detail = "Proxy error: \(msg) [\(domain) \(code)]"
            if !tlsNote.isEmpty { detail += " | \(tlsNote)" }
            let body = detail.data(using: .utf8) ?? Data()
            ProxyIO.writeAll(clientFD, "HTTP/1.1 502 Bad Gateway\r\n" +
                "Content-Type: text/plain; charset=utf-8\r\n" +
                "Access-Control-Allow-Origin: *\r\n" +
                "Content-Length: \(body.count)\r\nConnection: close\r\n\r\n")
            ProxyIO.writeAll(clientFD, body)
        }
        finish()
    }

    private func finish() {
        guard let cb = onFinish else { return }
        onFinish = nil
        session?.invalidateAndCancel()
        close(clientFD)
        cb(self)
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
        _ = LocalProxyServer.shared.start()
        bridge?.registerPluginInstance(FrpCertTrustPlugin())
    }
}
