"""Password protection, key derivation, TOTP and authenticated secret storage."""
import base64, hashlib, hmac, secrets, time, struct, ctypes, ctypes.util
from .config import MASTER, ENV
try:
    from argon2 import PasswordHasher
    PH = PasswordHasher()
    PASSWORD_ALGORITHM = 'argon2id'
except ImportError:
    if ENV == 'production':
        raise RuntimeError('Install argon2-cffi for production')
    PH = None
    PASSWORD_ALGORITHM = 'scrypt (development fallback)'

def password_hash(password):
    if PH:
        return PH.hash(password)
    salt = secrets.token_bytes(16)
    out = hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
    return 'scrypt$' + salt.hex() + '$' + out.hex()

def password_verify(encoded, password):
    try:
        if encoded.startswith('scrypt$'):
            _, salt, out = encoded.split('$')
            actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=32768, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
            return hmac.compare_digest(actual.hex(), out)
        return bool(PH and PH.verify(encoded, password))
    except Exception:
        return False

def derive(label):
    return hmac.new(MASTER, ('KeySentinel/v2/' + label).encode(), hashlib.sha256).digest()

def digest(value, label='fingerprint'):
    return hmac.new(derive(label), value.encode(), hashlib.sha256).hexdigest()
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    def aes_encrypt(key, nonce, data):
        return AESGCM(key).encrypt(nonce, data, b'KeySentinel/v2')

    def aes_decrypt(key, nonce, data):
        return AESGCM(key).decrypt(nonce, data, b'KeySentinel/v2')
    CRYPTO_BACKEND = 'cryptography AES-256-GCM'
except ImportError:
    lib = ctypes.CDLL(ctypes.util.find_library('crypto') or 'libcrypto.so.3')
    ptr = ctypes.c_void_p
    cint = ctypes.c_int
    for name, args, result in [('EVP_CIPHER_CTX_new', [], ptr), ('EVP_CIPHER_CTX_free', [ptr], None), ('EVP_aes_256_gcm', [], ptr), ('EVP_CIPHER_CTX_ctrl', [ptr, cint, cint, ptr], cint)]:
        f = getattr(lib, name)
        f.argtypes = args
        f.restype = result
    for mode in ['Encrypt', 'Decrypt']:
        getattr(lib, 'EVP_' + mode + 'Init_ex').argtypes = [ptr, ptr, ptr, ptr, ptr]
        getattr(lib, 'EVP_' + mode + 'Init_ex').restype = cint
        getattr(lib, 'EVP_' + mode + 'Update').argtypes = [ptr, ptr, ctypes.POINTER(cint), ptr, cint]
        getattr(lib, 'EVP_' + mode + 'Update').restype = cint
        getattr(lib, 'EVP_' + mode + 'Final_ex').argtypes = [ptr, ptr, ctypes.POINTER(cint)]
        getattr(lib, 'EVP_' + mode + 'Final_ex').restype = cint

    def crypt(key, nonce, data, decrypt=False):
        ctx = lib.EVP_CIPHER_CTX_new()
        length = cint()
        mode = 'Decrypt' if decrypt else 'Encrypt'
        if not ctx:
            raise RuntimeError('OpenSSL allocation failed')
        init = getattr(lib, 'EVP_' + mode + 'Init_ex')
        update = getattr(lib, 'EVP_' + mode + 'Update')
        final = getattr(lib, 'EVP_' + mode + 'Final_ex')
        try:
            if init(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
                raise ValueError('AES init failed')
            if lib.EVP_CIPHER_CTX_ctrl(ctx, 9, len(nonce), None) != 1:
                raise ValueError('Nonce init failed')
            if init(ctx, None, None, key, nonce) != 1:
                raise ValueError('Key init failed')
            aad = b'KeySentinel/v2'
            if update(ctx, None, ctypes.byref(length), aad, len(aad)) != 1:
                raise ValueError('AAD failed')
            if decrypt:
                if len(data) < 16:
                    raise ValueError('Invalid ciphertext')
                data, tag = (data[:-16], data[-16:])
                if lib.EVP_CIPHER_CTX_ctrl(ctx, 17, 16, ctypes.create_string_buffer(tag)) != 1:
                    raise ValueError('Tag failed')
            out = ctypes.create_string_buffer(len(data) + 32)
            if update(ctx, out, ctypes.byref(length), data, len(data)) != 1:
                raise ValueError('AES operation failed')
            n = length.value
            if final(ctx, ctypes.byref(out, n), ctypes.byref(length)) != 1:
                raise ValueError('Secret authentication failed')
            result = out.raw[:n + length.value]
            if not decrypt:
                tag = ctypes.create_string_buffer(16)
                if lib.EVP_CIPHER_CTX_ctrl(ctx, 16, 16, tag) != 1:
                    raise ValueError('Tag generation failed')
                result += tag.raw
            return result
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)

    def aes_encrypt(key, nonce, data):
        return crypt(key, nonce, data)

    def aes_decrypt(key, nonce, data):
        return crypt(key, nonce, data, True)
    CRYPTO_BACKEND = 'OpenSSL EVP AES-256-GCM'

def seal(value):
    nonce = secrets.token_bytes(12)
    return base64.urlsafe_b64encode(nonce + aes_encrypt(derive('encryption'), nonce, value.encode())).decode()

def unseal(value):
    try:
        data = base64.urlsafe_b64decode(value)
        if len(data) < 28:
            raise ValueError('Invalid ciphertext length')
        return aes_decrypt(derive('encryption'), data[:12], data[12:]).decode()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError('Ciphertext authentication failed') from exc

def totp_code(secret, t=None):
    key = base64.b32decode(secret)
    counter = int((t or time.time()) // 30)
    data = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = data[-1] & 15
    return str((struct.unpack('>I', data[offset:offset + 4])[0] & 2147483647) % 1000000).zfill(6)

def totp_valid(secret, code):
    if not code or not code.isdigit() or len(code) != 6:
        return False
    return any((hmac.compare_digest(totp_code(secret, time.time() + shift), code) for shift in (-30, 0, 30)))

def sign_request(secret, method, path, timestamp, nonce, body=b''):
    canonical = '\n'.join([method.upper(), path, str(timestamp), nonce, hashlib.sha256(body).hexdigest()])
    return hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
