import Foundation
import Security
import Capacitor

/// 仅按证书字节级指纹信任 frp-act.com 的自签证书，不影响其它任何 HTTPS 站点。
@objc(FrpCertTrustPlugin)
class FrpCertTrustPlugin: CAPPlugin, CAPBridgedPlugin {
    let identifier = "FrpCertTrustPlugin"
    let jsName = "FrpCertTrust"
    let pluginMethods: [CAPPluginMethod] = []

    private static let trustedHost = "frp-act.com"
    // SakuraFrp Automatic TLS sn.776466882 (DNS: frp-act.com)
    // SHA-256(DER) = b371ec27c430caaf7b20f4bb3f342c41d6f098ba86cf6c0f5ee66abe82f5b8e2
    // 有效期: 2026-06-12 ~ 2027-06-12；证书更换后需同步更新此常量
    private static let trustedCertDER = "MIIDODCCAiCgAwIBAgIELkfxwjANBgkqhkiG9w0BAQsFADBQMQswCQYDVQQGEwJDTjEtMCsGA1UEAxMkU2FrdXJhRnJwIEF1dG9tYXRpYyBUTFMgc24uNzc2NDY2ODgyMRIwEAYDVQQFEwk3NzY0NjY4ODIwHhcNMjYwNjEyMTUyMDI1WhcNMjcwNjEyMTUyMDI1WjBQMQswCQYDVQQGEwJDTjEtMCsGA1UEAxMkU2FrdXJhRnJwIEF1dG9tYXRpYyBUTFMgc24uNzc2NDY2ODgyMRIwEAYDVQQFEwk3NzY0NjY4ODIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC+nSCZVUnw0t/AGK8qgP4VipP3Jvv3AsA/L/H6fNZq6uxYXAWnHhEbpsKlKaDPbv5yzz6nZngfbHlUv54dTE6n1Irfbvbe3Md/K0FEkfyAVQ25HyzE14/OLDyn/I0eY5aVHS/PPCnWYJmgfzcYoQ3UA0EDbixXzkCBCImJmoEqVJtKFs0koRE/M2CKKjElhCGfTqZvJiUYmKP4X0CUAAKdyvelkTkHcMHf6q9NPyn/Z3B/Colmnhgf5gJJTecrfx+iTUJdJ862lUH+Cgm9jIiS9KBsqYtx95hWV+Ri7NDIHwtwh5pR/XvEvYsbkImwhbKk/kqrACMqAhwgdu6G+iQVAgMBAAGjGjAYMBYGA1UdEQQPMA2CC2ZycC1hY3QuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQA4wtb4b04oUjrP93qggobP5uucjsUHSeJQSyi5qw5VA/MtRj0r6Qu0qQwpBj9o8r21986U5GpwlmWNmNNcVS5mnfWTi40ub5J/FScoeR2nZwF8UCoPhurcLYJwFVaNm5cQmiLdASz0VKR9pDlpqiTf+5pEKJJVT6ELIrcDd6+YkYc0roVb2DmcoILZKW3CXvlZaG+XnOEAb2ws7TwBvVAaxbItTFoYJpNI+XnBK/huUC5tdB0y6VE3bXP+KsXAnKfZUFrrEATzkBLFaFe4GTcHu62hUsgZqCiAuJXyJK8rrvQeyGi6UtcNB1DsBXoTc7OCkr6TQ3VUZnHEOP5LylFW"

    @objc override func handleWKWebViewURLAuthenticationChallenge(
        _ challenge: URLAuthenticationChallenge,
        completionHandler completion: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) -> Bool {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust,
              challenge.protectionSpace.host == FrpCertTrustPlugin.trustedHost,
              challenge.previousFailureCount == 0,
              let leaf = SecTrustGetCertificateAtIndex(trust, 0),
              let expectedDER = Data(base64Encoded: FrpCertTrustPlugin.trustedCertDER) else {
            return false
        }

        // 严格比对整张 DER 证书，防止任何中间人替换
        let actualDER = SecCertificateCopyData(leaf) as Data
        guard actualDER == expectedDER else {
            return false
        }

        // 将这张自签证书设为唯一信任锚点
        SecTrustSetAnchorCertificates(trust, [leaf] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)

        var evalError: CFError?
        if !SecTrustEvaluateWithError(trust, &evalError) {
            // 樱花 FRP 自动证书没有 CA / KeyUsage 扩展，iOS 18.4+ 可能仍判失败；
            // 上方已完成 DER 字节级比对，此处仅为放行该具体证书添加信任例外
            if let exceptions = SecTrustCopyExceptions(trust) {
                SecTrustSetExceptions(trust, exceptions)
            }
        }

        completion(.useCredential, URLCredential(trust: trust))
        return true
    }
}

class ViewController: CAPBridgeViewController {
    override func capacitorDidLoad() {
        bridge?.registerPluginInstance(FrpCertTrustPlugin())
    }
}
