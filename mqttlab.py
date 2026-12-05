"""Minimalus MQTT 3.1.1 brokeris, klientas ir TCP "tap" - laboratorinio eksperimento komponentai.
Tik standartinė Python biblioteka (+ cryptography sertifikatams generuoti)."""
import struct, socket, ssl, threading, time, json, hmac, hashlib, os, base64, datetime, ipaddress

# ---------- MQTT paketų pagalbinės funkcijos ----------
def enc_len(n):
    out = bytearray()
    while True:
        d = n % 128; n //= 128
        if n: d |= 0x80
        out.append(d)
        if not n: return bytes(out)

def enc_str(s):
    b = s.encode() if isinstance(s, str) else s
    return struct.pack('!H', len(b)) + b

def recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c: raise ConnectionError('closed')
        buf += c
    return buf

def read_packet(sock):
    b0 = recv_exact(sock, 1)[0]
    mult, length = 1, 0
    while True:
        d = recv_exact(sock, 1)[0]
        length += (d & 127) * mult
        if not d & 128: break
        mult *= 128
        if mult > 128 ** 3: raise ValueError('bad length')
    return b0 >> 4, b0 & 15, (recv_exact(sock, length) if length else b'')

def pkt(t, flags, body): return bytes([(t << 4) | flags]) + enc_len(len(body)) + body

def topic_match(filt, topic):
    f, t = filt.split('/'), topic.split('/')
    for i, x in enumerate(f):
        if x == '#': return True
        if i >= len(t): return False
        if x != '+' and x != t[i]: return False
    return len(f) == len(t)

def read_str(b, i):
    n = struct.unpack('!H', b[i:i+2])[0]
    return b[i+2:i+2+n], i + 2 + n

# ---------- slaptažodžių maiša ----------
def hash_pw(pw, iters=100_000):
    salt = os.urandom(16)
    h = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt, iters)
    return f"pbkdf2${iters}${base64.b64encode(salt).decode()}${base64.b64encode(h).decode()}"

def check_pw(pw, stored):
    _, iters, salt, h = stored.split('$')
    calc = hashlib.pbkdf2_hmac('sha256', pw.encode(), base64.b64decode(salt), int(iters))
    return hmac.compare_digest(calc, base64.b64decode(h))

# ---------- brokeris ----------
class Broker:
    """cfg: port, tls{cert,key,min_version}|None, users{vardas:maiša}|None (None = anonimiška prieiga),
    acl{vardas:{pub:[...],sub:[...]}}|None, log_path"""
    def __init__(self, cfg):
        self.cfg = cfg; self.sessions = {}; self.lock = threading.Lock()
        self.log_records = []; self.log_lock = threading.Lock(); self.running = False
        self.ctx = None
        if cfg.get('tls'):
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.minimum_version = {'1.0': ssl.TLSVersion.TLSv1, '1.2': ssl.TLSVersion.TLSv1_2,
                                        '1.3': ssl.TLSVersion.TLSv1_3}[cfg['tls'].get('min_version', '1.2')]
            if cfg['tls'].get('min_version') == '1.0':
                self.ctx.set_ciphers('DEFAULT:@SECLEVEL=0')
            self.ctx.load_cert_chain(cfg['tls']['cert'], cfg['tls']['key'])

    def log(self, **kw):
        kw['ts'] = datetime.datetime.now().isoformat(timespec='milliseconds')
        with self.log_lock:
            self.log_records.append(kw)
            if self.cfg.get('log_path'):
                with open(self.cfg['log_path'], 'a') as f: f.write(json.dumps(kw) + '\n')

    def start(self):
        self.srv = socket.socket(); self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(('127.0.0.1', self.cfg['port'])); self.srv.listen(128); self.srv.settimeout(0.2)
        self.running = True
        self.acc = threading.Thread(target=self._accept, daemon=True); self.acc.start()
        return self

    def stop(self):
        self.running = False
        self.acc.join(1.0)
        try: self.srv.close()
        except Exception: pass
        with self.lock:
            for s in list(self.sessions.values()):
                try: s['conn'].close()
                except Exception: pass

    def _accept(self):
        while self.running:
            try: conn, addr = self.srv.accept()
            except socket.timeout: continue
            except OSError: return
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _acl_ok(self, user, kind, topic_or_filter):
        acl = self.cfg.get('acl')
        if acl is None: return True
        rules = acl.get(user, {}).get(kind, [])
        return any(topic_match(p.replace('%u', user or ''), topic_or_filter) for p in rules)

    def _handle(self, conn, addr):
        ip = addr[0]; cid = None; user = None
        try:
            conn.settimeout(10)
            if self.ctx:
                try: conn = self.ctx.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError) as e:
                    self.log(event='tls_handshake_failed', ip=ip, reason=type(e).__name__); conn.close(); return
            tlsv = conn.version() if self.ctx else None
            t, fl, body = read_packet(conn)
            if t != 1: conn.close(); return
            name, i = read_str(body, 0); level = body[i]; cflags = body[i+1]; ka = struct.unpack('!H', body[i+2:i+4])[0]; i += 4
            cidb, i = read_str(body, i); cid = cidb.decode(errors='replace')
            if cflags & 0x04:  # will
                _, i = read_str(body, i); _, i = read_str(body, i)
            u = pw = None
            if cflags & 0x80: ub, i = read_str(body, i); u = ub.decode(errors='replace')
            if cflags & 0x40: pb, i = read_str(body, i); pw = pb.decode(errors='replace')
            user = u; rc = 0; result = 'accepted'
            users = self.cfg.get('users')
            if users is not None:
                if u is None: rc, result = 5, 'rejected_anonymous'
                elif u not in users or pw is None or not check_pw(pw, users[u]): rc, result = 4, 'rejected_bad_credentials'
            self.log(event='connect', ip=ip, client_id=cid, user=u, result=result, tls=tlsv)
            conn.sendall(pkt(2, 0, bytes([0, rc])))
            if rc: conn.close(); return
            sess = {'conn': conn, 'subs': [], 'user': u, 'wlock': threading.Lock(), 'cid': cid}
            with self.lock: self.sessions[cid] = sess
            conn.settimeout((ka * 1.5) if ka else None)
            while True:
                t, fl, body = read_packet(conn)
                if t == 3:
                    tp, j = read_str(body, 0); topic = tp.decode(errors='replace'); qos = (fl >> 1) & 3
                    if qos: pid = body[j:j+2]; j += 2
                    payload = body[j:]
                    if not self._acl_ok(u, 'pub', topic):
                        self.log(event='publish_denied', client_id=cid, user=u, topic=topic)
                    else:
                        self._route(topic, payload)
                    if qos == 1: self._send(sess, pkt(4, 0, pid))
                elif t == 8:
                    pid = body[:2]; j = 2; rcs = []
                    while j < len(body):
                        fb, j = read_str(body, j); filt = fb.decode(errors='replace'); j += 1
                        if self._acl_ok(u, 'sub', filt): sess['subs'].append(filt); rcs.append(0)
                        else: rcs.append(0x80); self.log(event='subscribe_denied', client_id=cid, user=u, filter=filt)
                    self._send(sess, pkt(9, 0, pid + bytes(rcs)))
                elif t == 12: self._send(sess, pkt(13, 0, b''))
                elif t == 14: break
        except (ConnectionError, OSError, ValueError, ssl.SSLError, struct.error, IndexError):
            pass
        finally:
            with self.lock:
                if cid and self.sessions.get(cid, {}).get('conn') is conn: self.sessions.pop(cid, None)
            try: conn.close()
            except Exception: pass

    def _send(self, sess, data):
        with sess['wlock']: sess['conn'].sendall(data)

    def _route(self, topic, payload):
        data = pkt(3, 0, enc_str(topic) + payload)
        with self.lock: targets = list(self.sessions.values())
        for s in targets:
            if any(topic_match(f, topic) for f in s['subs']):
                try: self._send(s, data)
                except OSError: pass

# ---------- klientas ----------
class Client:
    def __init__(self, port, cid, user=None, pw=None, ctx=None, host='127.0.0.1', hostname='localhost', keepalive=60):
        self.port, self.cid, self.user, self.pw, self.ctx = port, cid, user, pw, ctx
        self.host, self.hostname, self.ka = host, hostname, keepalive
        self.sock = None; self.on_message = None; self.thread = None

    def connect(self, timeout=10):
        s = socket.create_connection((self.host, self.port), timeout=timeout)
        if self.ctx: s = self.ctx.wrap_socket(s, server_hostname=self.hostname)
        s.settimeout(timeout); self.sock = s
        flags = 0x02; pl = enc_str(self.cid)
        if self.user is not None: flags |= 0x80; pl += enc_str(self.user)
        if self.pw is not None: flags |= 0x40; pl += enc_str(self.pw)
        s.sendall(pkt(1, 0, enc_str('MQTT') + bytes([4, flags]) + struct.pack('!H', self.ka) + pl))
        t, _, body = read_packet(s)
        return body[1] if t == 2 else -1

    def version(self): return self.sock.version() if self.ctx else None

    def publish(self, topic, payload):
        self.sock.sendall(pkt(3, 0, enc_str(topic) + (payload if isinstance(payload, bytes) else payload.encode())))

    def subscribe(self, filt, pid=1):
        self.sock.sendall(pkt(8, 2, struct.pack('!H', pid) + enc_str(filt) + b'\x00'))
        while True:
            t, _, body = read_packet(self.sock)
            if t == 9: return body[2]

    def loop_start(self, on_message):
        self.on_message = on_message; self.sock.settimeout(None)
        def run():
            try:
                while True:
                    t, fl, body = read_packet(self.sock)
                    if t == 3:
                        tp, j = read_str(body, 0); on_message(tp.decode(), body[j:])
            except (OSError, ConnectionError, ValueError): pass
        self.thread = threading.Thread(target=run, daemon=True); self.thread.start()
        def ping():   # MQTT 3.1.1 §3.12: PINGREQ, kad brokeris nenutrauktų ryšio po 1.5 x keep-alive
            while True:
                time.sleep(self.ka / 2)
                try: self.sock.sendall(pkt(12, 0, b''))
                except OSError: return
        threading.Thread(target=ping, daemon=True).start()

    def close(self):
        try: self.sock.sendall(pkt(14, 0, b''))
        except Exception: pass
        try: self.sock.close()
        except Exception: pass

# ---------- TCP "tap" (analogas Wireshark: fiksuoja baitus tarp kliento ir brokerio) ----------
class Tap:
    def __init__(self, listen_port, target_port):
        self.lp, self.tp = listen_port, target_port; self.captured = bytearray(); self.lock = threading.Lock(); self.running = True
        self.srv = socket.socket(); self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(('127.0.0.1', listen_port)); self.srv.listen(16); self.srv.settimeout(0.2)
        threading.Thread(target=self._accept, daemon=True).start()
    def _accept(self):
        while self.running:
            try: c, _ = self.srv.accept()
            except socket.timeout: continue
            except OSError: return
            try: u = socket.create_connection(('127.0.0.1', self.tp))
            except OSError: c.close(); continue
            for a, b in ((c, u), (u, c)):
                threading.Thread(target=self._pipe, args=(a, b), daemon=True).start()
    def _pipe(self, a, b):
        try:
            while True:
                d = a.recv(4096)
                if not d: break
                with self.lock: self.captured += d
                b.sendall(d)
        except OSError: pass
        finally:
            for s in (a, b):
                try: s.shutdown(socket.SHUT_RDWR)
                except OSError: pass
    def stop(self):
        self.running = False
        try: self.srv.close()
        except Exception: pass

# ---------- sertifikatai ----------
def make_pki(outdir, prefix, cn='localhost'):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'{prefix}-lab-CA')])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    paths = {k: os.path.join(outdir, f'{prefix}_{k}.pem') for k in ('ca', 'cert', 'key')}
    open(paths['ca'], 'wb').write(ca.public_bytes(serialization.Encoding.PEM))
    open(paths['cert'], 'wb').write(cert.public_bytes(serialization.Encoding.PEM))
    open(paths['key'], 'wb').write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return paths

def client_ctx(cafile, min_version=ssl.TLSVersion.TLSv1_2):
    c = ssl.create_default_context(cafile=cafile); c.minimum_version = min_version; return c
