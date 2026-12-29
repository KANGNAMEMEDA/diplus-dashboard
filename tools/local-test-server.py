#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
迪加车辆看板 —— Windows 本地联调测试服务（仅用 Python 标准库）

功能：
  1. 在 127.0.0.1:8765 托管 www/ 前端，并注入 Capacitor 插件模拟层与预置配置；
  2. 在 127.0.0.1:18988 运行与 ios/App/App/FrpCertTrust.swift 行为一致的本地代理：
     - 解析 __dst 参数还原真实目标
     - 仅允许 host=frp-act.com 且叶证书 DER 的 SHA-256 与白名单完全一致
     - 透传状态码、响应头、Range/Content-Range 与 CORS 头

用法：
  python tools/local-test-server.py            # 启动页面 + 代理，浏览器打开 http://127.0.0.1:8765/
  python tools/local-test-server.py --check    # 只跑接口与证书锁定自检，不常驻
"""

import argparse
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WWW_DIR = os.path.join(ROOT, 'www')
CERT_FILE = os.path.join(ROOT, 'SakuraFrp-Automatic-TLS.crt')

WEB_PORT = 8765
PROXY_PORT = 18988

TRUSTED_HOST = 'frp-act.com'
# SHA-256(DER) of SakuraFrp Automatic TLS sn.776466882 (有效期至 2027-06-12)
TRUSTED_CERT_SHA256 = 'b371ec27c430caaf7b20f4bb3f342c41d6f098ba86cf6c0f5ee66abe82f5b8e2'

DEFAULT_CFG = {
    'protocol': 'https',
    'ip': 'frp-act.com',
    'port': 26222,
    'auth': 'wzm666',
    'autoRefresh': 15,
}

HOP_HEADERS = {
    'host', 'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'te', 'trailer', 'transfer-encoding', 'upgrade', 'content-encoding',
    'content-length', 'access-control-allow-origin', 'access-control-allow-headers',
}


def log(msg):
    print(msg, flush=True)


def cert_sha256_der(der):
    return hashlib.sha256(der).hexdigest()


def verify_pinned_cert(der, host):
    """等价于 Swift FrpCertPinning.accept：仅放行指定主机的指定叶证书。"""
    if host != TRUSTED_HOST:
        return False, 'host not allowed'
    if not der:
        return False, 'no peer certificate'
    actual = cert_sha256_der(der)
    if actual != TRUSTED_CERT_SHA256:
        return False, 'certificate fingerprint mismatch: ' + actual
    return True, actual


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        if os.environ.get('LOCAL_TEST_VERBOSE'):
            log('[proxy] ' + (fmt % args))

    def _cors_preflight(self):
        body = b''
        self.send_response(204)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', '*')
        self.send_header('Content-Length', '0')
        self.send_header('Connection', 'close')
        self.end_headers()

    def _error(self, code, text):
        body = text.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        if self.command == 'OPTIONS':
            self._cors_preflight()
            return

        parsed = urllib.parse.urlsplit(self.path)
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        dst = next((v for k, v in pairs if k == '__dst'), None)
        if not dst:
            self._error(400, 'Missing __dst parameter')
            return

        dst_url = urllib.parse.urlsplit(dst)
        host = dst_url.hostname or ''
        port = dst_url.port or (443 if dst_url.scheme == 'https' else 80)
        if dst_url.scheme != 'https':
            self._error(403, 'Only HTTPS targets are allowed: ' + dst_url.scheme)
            return

        target_query = urllib.parse.urlencode([(k, v) for k, v in pairs if k != '__dst'])
        target_path = parsed.path + ('?' + target_query if target_query else '')

        body = b''
        if self.headers.get('Content-Length'):
            try:
                body = self.rfile.read(int(self.headers['Content-Length']))
            except (ValueError, OSError):
                self._error(400, 'Invalid Content-Length')
                return

        req_headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in HOP_HEADERS and k.lower() != 'origin'
        }

        # Range 修复（与 iOS FrpCertTrust.swift 的 ProxyConnection 行为一致）：
        # 迪加 videoStream 会把带结尾的 Range 的 total 镜像成 end+1（bytes 0-1/2），
        # WebKit 视频播放器因此报 MEDIA_ERR_SRC_NOT_SUPPORTED（错误码 4）。
        # 开放式 Range（bytes=S-）会返回真实 total，故改发开放式请求，
        # 再在响应里用真实 total 重写 Content-Range 并按客户端请求的结尾截断 body。
        # 客户端未带 Range 的 GET 也归一化：同样改发 bytes=0-，给客户端回 200+Content-Length
        # 并声明 Accept-Ranges: bytes，让 WebKit 识别 Range 支持、边下边播（moov 在文件尾）。
        range_fix = None
        force200 = False
        range_hdr = self.headers.get('Range')
        if range_hdr:
            m = re.match(r'^\s*bytes\s*=\s*(\d+)-(\d*)\s*$', range_hdr)
            if m:
                start = int(m.group(1))
                end = int(m.group(2)) if m.group(2) else None
                range_fix = (start, end)
                req_headers['Range'] = 'bytes=%d-' % start
        elif self.command == 'GET':
            range_fix = (0, None)
            force200 = True
            req_headers['Range'] = 'bytes=0-'

        # 关闭系统 CA 校验，改由严格的证书指纹白名单决定信任（与 iOS 原生实现一致）
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        conn = None
        try:
            conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=20)
            conn.request(self.command, target_path, body=body, headers=req_headers)
            resp = conn.getresponse()
            der = conn.sock.getpeercert(binary_form=True) if conn.sock else None
            ok, detail = verify_pinned_cert(der, host)
            if not ok:
                self._error(502, 'TLS pin rejected: ' + detail)
                return

            # 用上游返回的真实 total 重写响应：带 Range 回 206+修正的 Content-Range+Accept-Ranges；
            # 无 Range（force200）回 200+Content-Length+Accept-Ranges，让播放器边下边播
            new_cr = None
            body_limit = None
            accept_ranges = False
            out_status = resp.status
            out_length = None
            if range_fix and resp.status == 206:
                cr = resp.getheader('Content-Range') or ''
                m = re.match(r'^bytes\s+\d+-\d+/(\d+)\s*$', cr)
                if m:
                    total = int(m.group(1))
                    start, end = range_fix
                    if total > start:
                        if force200:
                            out_status = 200
                            accept_ranges = True
                            out_length = total
                        else:
                            real_end = min(end, total - 1) if end is not None else total - 1
                            new_cr = 'bytes %d-%d/%d' % (start, real_end, total)
                            accept_ranges = True
                            if end is not None:
                                body_limit = max(0, real_end - start + 1)
                                out_length = body_limit
                            else:
                                out_length = total - start

            self.send_response(out_status)
            for key, val in resp.getheaders():
                lk = key.lower()
                if lk in HOP_HEADERS:
                    continue
                if lk == 'content-range' and (new_cr or force200):
                    continue
                if lk == 'content-length' and out_length is not None:
                    continue
                self.send_header(key, val)
            if new_cr:
                self.send_header('Content-Range', new_cr)
            if out_length is not None:
                self.send_header('Content-Length', str(out_length))
            if accept_ranges:
                self.send_header('Accept-Ranges', 'bytes')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Access-Control-Allow-Headers', '*')
            self.send_header('Connection', 'close')
            self.end_headers()

            sent = 0
            while True:
                if body_limit is not None:
                    want = min(65536, body_limit - sent)
                    if want <= 0:
                        break
                    chunk = resp.read(want)
                else:
                    chunk = resp.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                sent += len(chunk)
        except Exception as exc:
            try:
                self._error(502, 'Proxy error: ' + str(exc))
            except Exception:
                pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_HEAD = _handle


INJECT_JS = """<script>
(function () {
  window.Capacitor = {
    Plugins: {
      FrpCertTrust: {
        getProxyPort: async function () { return { port: %d }; }
      }
    }
  };
  var key = 'diplus_dashboard_cfg.v1';
  if (!localStorage.getItem(key)) {
    localStorage.setItem(key, JSON.stringify(%s));
  }
})();
</script>""" % (PROXY_PORT, json.dumps(DEFAULT_CFG, ensure_ascii=False))


class StaticHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=WWW_DIR, **kwargs)

    def log_message(self, fmt, *args):
        if os.environ.get('LOCAL_TEST_VERBOSE'):
            log('[web] ' + (fmt % args))

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path in ('/', '/index.html'):
            html = open(os.path.join(WWW_DIR, 'index.html'), 'r', encoding='utf-8').read()
            html = html.replace('</head>', INJECT_JS + '\n</head>', 1)
            body = html.encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()


def proxy_request(path, dst='https://frp-act.com:26222', headers=None):
    """通过本地代理发一次请求，返回 (status, headers, bytes)。"""
    qs = urllib.parse.urlsplit(path).query
    full = path + ('&' if qs else '?') + '__dst=' + urllib.parse.quote(dst, safe='')
    conn = http.client.HTTPConnection('127.0.0.1', PROXY_PORT, timeout=25)
    try:
        conn.request('GET', full, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def run_check():
    if not os.path.exists(CERT_FILE):
        log('本地证书文件不存在：' + CERT_FILE)
        return 1

    import subprocess
    der = subprocess.check_output(['openssl', 'x509', '-in', CERT_FILE, '-outform', 'DER'])
    expected = cert_sha256_der(der)
    log('本地证书 SHA-256 : ' + expected)
    log('iOS 白名单 SHA-256: ' + TRUSTED_CERT_SHA256)
    if expected != TRUSTED_CERT_SHA256:
        log('[FAIL] 证书指纹与 iOS 白名单不一致')
        return 1
    log('[PASS] 证书指纹与 iOS 原生白名单一致')

    srv = ThreadingHTTPServer(('127.0.0.1', PROXY_PORT), ProxyHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        auth = DEFAULT_CFG['auth']

        st, _, body = proxy_request('/api/getExpiry?auth=' + auth)
        info = json.loads(body.decode('utf-8'))
        assert st == 200 and info.get('versionName'), (st, body[:200])
        log('[PASS] /api/getExpiry -> ' + info['versionName'] + ' (v' + str(info.get('versionCode')) + ')')

        st, _, body = proxy_request('/api/getVal?name=' + urllib.parse.quote('电量百分比') + '&auth=' + auth)
        val = json.loads(body.decode('utf-8'))
        assert st == 200 and val.get('success'), (st, body[:200])
        log('[PASS] /api/getVal(电量百分比) -> ' + str(val.get('val')))

        st, _, body = proxy_request('/api/videoDirs?type=0&startTime=0&endTime=0&auth=' + auth)
        dirs = json.loads(body.decode('utf-8'))
        assert st == 200 and isinstance(dirs, list) and dirs, (st, body[:200])
        log('[PASS] /api/videoDirs(type=0) -> %d 天，最新 %s' % (len(dirs), dirs[0]))

        day = dirs[0]
        st, _, body = proxy_request('/api/videoFiles?type=0&dir=' + day + '&auth=' + auth)
        files = json.loads(body.decode('utf-8'))
        assert st == 200 and isinstance(files, list) and files, (st, body[:200])
        log('[PASS] /api/videoFiles(%s) -> %d 条' % (day, len(files)))

        key = urllib.parse.quote(files[0]['key'], safe='')
        st, hdr, body = proxy_request('/api/videoStream?key=' + key + '&quality=origin&auth=' + auth,
                                      headers={'Range': 'bytes=0-1023'})
        assert st == 206 and len(body) == 1024, (st, len(body))
        log('[PASS] /api/videoStream(Range 0-1023) -> HTTP %d, %d bytes, Content-Type=%s'
            % (st, len(body), hdr.get('Content-Type')))

        st, hdr, body = proxy_request('/api/videoStream?key=' + key + '&quality=origin&auth=' + auth,
                                      headers={'Range': 'bytes=0-1'})
        cr = hdr.get('Content-Range', '')
        m = re.match(r'^bytes 0-1/(\d+)$', cr)
        assert st == 206 and m and len(body) == 2, (st, cr, len(body))
        assert int(m.group(1)) > 100000, 'Content-Range total 疑似仍被镜像: ' + cr
        log('[PASS] Content-Range 修正 -> %s（真实大小），body %d 字节' % (cr, len(body)))

        st, hdr, body = proxy_request('/api/videoStream?key=' + key + '&quality=origin&auth=' + auth,
                                      headers={'Range': 'bytes=100-199'})
        cr = hdr.get('Content-Range', '')
        m = re.match(r'^bytes 100-199/(\d+)$', cr)
        assert st == 206 and m and len(body) == 100, (st, cr, len(body))
        assert int(m.group(1)) > 100000, 'Content-Range total 疑似仍被镜像: ' + cr
        log('[PASS] 非零起点 Range -> %s，body %d 字节' % (cr, len(body)))

        smallest = min(files, key=lambda f: (f.get('endTime') or 0) - (f.get('startTime') or 0))
        skey = urllib.parse.quote(smallest['key'], safe='')
        st, hdr, body = proxy_request('/api/videoStream?key=' + skey + '&quality=origin&auth=' + auth)
        cl = int(hdr.get('Content-Length', '0'))
        assert st == 200 and hdr.get('Accept-Ranges') == 'bytes', (st, dict(hdr))
        assert 'Content-Range' not in hdr, dict(hdr)
        assert cl > 100000 and len(body) == cl, (cl, len(body))
        log('[PASS] 无 Range GET -> 200 + Content-Length=%d + Accept-Ranges: bytes（边下边播）' % cl)

        st, _, body = proxy_request('/api/getExpiry?auth=' + auth, dst='https://example.com:443')
        assert st == 502 and b'host not allowed' in body, (st, body[:200])
        log('[PASS] 非白名单主机被拒绝 -> HTTP 502 host not allowed')

        st, _, body = proxy_request('/api/getExpiry?auth=' + auth, dst='http://frp-act.com:26222')
        assert st == 403, (st, body[:200])
        log('[PASS] 明文 HTTP 目标被拒绝 -> HTTP 403')

        log('\n全部本地联调检查通过。')
        return 0
    finally:
        srv.shutdown()


def run_server():
    proxy = ThreadingHTTPServer(('127.0.0.1', PROXY_PORT), ProxyHandler)
    web = ThreadingHTTPServer(('127.0.0.1', WEB_PORT), StaticHandler)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    log('本地代理已启动: http://127.0.0.1:%d  (目标白名单 %s, 证书指纹 %s...)'
        % (PROXY_PORT, TRUSTED_HOST, TRUSTED_CERT_SHA256[:16]))
    log('App 页面已启动: http://127.0.0.1:%d/' % WEB_PORT)
    log('预置配置: %s://%s:%d, auth=%s' % (
        DEFAULT_CFG['protocol'], DEFAULT_CFG['ip'], DEFAULT_CFG['port'], DEFAULT_CFG['auth']))
    log('按 Ctrl+C 停止。')
    try:
        web.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        web.shutdown()
        proxy.shutdown()


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--check', action='store_true', help='只跑接口与证书锁定自检')
    args = ap.parse_args()
    sys.exit(run_check() if args.check else run_server())
