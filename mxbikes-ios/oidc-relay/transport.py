"""Bounded end-to-end encrypted transfer helpers; no repository credentials."""
import base64,hashlib,json,os,re
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
CHUNK=8*1024**2
MAX_RESULT=24*1024**2
LIMITS={"harness":16*1024**2,"aot":128*1024**2,"state":1024**3,"compat":128*1024**2}
HEX=re.compile(r"^[0-9a-f]{64}$")
TUNNEL=re.compile(r"^https://[a-z0-9-]+\.trycloudflare\.com$")
AUDIENCE="https://arm64-lab-relay.invalid/native-v1"
def raw(obj):return json.dumps(obj,separators=(",",":")).encode()
def b64(data):return base64.b64encode(data).decode("ascii")
def unb64(data):return base64.b64decode(data,validate=True)
def digest(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def pub(key):return key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
def derive(key,remote,session):
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=session.encode(),info=b"mxb-native-relay-v1").derive(key.exchange(x25519.X25519PublicKey.from_public_bytes(remote)))
def seal(key,session,path,direction,payload):
    n=os.urandom(12)
    return n+AESGCM(key).encrypt(n,payload,(session+"|"+path+"|"+direction).encode())
def open_box(key,session,path,direction,body):
    if len(body)<28:raise ValueError("invalid encrypted body")
    return AESGCM(key).decrypt(body[:12],body[12:],(session+"|"+path+"|"+direction).encode())
