# app.py
from flask import Flask, render_template, request, jsonify
import time, os, json, base64

from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = Flask(__name__, template_folder="templates", static_folder="static")


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()

def unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())

def now():
    return time.perf_counter()


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    graphJSON = None

    if request.method == "POST":
        algo = request.form.get("algorithm", "RSA")
        operation = request.form.get("operation", "encrypt")
        key_size_input = request.form.get("key_size", "").strip()
        message_text = request.form.get("message", "") # message_text akan kosong jika inputnya kosong

        message_bytes = message_text.encode()

        # ---------- RSA flow ----------
        if algo == "RSA":
            # Jika key_size_input kosong, default ke 2048
            try:
                key_bits = int(key_size_input) if key_size_input else 2048
            except ValueError:
                key_bits = 2048 # Fallback jika input tidak valid

            t0 = now()
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
            public_key = private_key.public_key()
            t1 = now()
            keygen_time = round(t1 - t0, 6)

            if operation == "encrypt":
                # Handle empty message to prevent exception, though technically padding should handle it
                if not message_bytes:
                    message_bytes = b"Default message for empty input"

                t2 = now()
                ciphertext = public_key.encrypt(
                    message_bytes,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
                t3 = now()
                enc_time = round(t3 - t2, 6)

                result = {
                    "Algorithm": "RSA",
                    "Operation": "encrypt",
                    "Key Size (bits)": key_bits,
                    "Key Gen Time (s)": keygen_time,
                    "Enc Time (s)": enc_time,
                    "Plaintext (bytes)": len(message_bytes),
                    "Ciphertext (bytes_raw)": len(ciphertext),
                    "Ciphertext (base64)": b64(ciphertext)
                }

            elif operation == "decrypt":
                # Expect base64 ciphertext in message_text
                try:
                    ciphertext = unb64(message_text)
                    t2 = now()
                    plaintext = private_key.decrypt(
                        ciphertext,
                        padding.OAEP(
                            mgf=padding.MGF1(algorithm=hashes.SHA256()),
                            algorithm=hashes.SHA256(),
                            label=None
                        )
                    )
                    t3 = now()
                    dec_time = round(t3 - t2, 6)
                    result = {
                        "Algorithm": "RSA",
                        "Operation": "decrypt",
                        "Key Size (bits)": key_bits,
                        "Key Gen Time (s)": keygen_time,
                        "Dec Time (s)": dec_time,
                        "Ciphertext (bytes_raw)": len(ciphertext),
                        "Plaintext (bytes)": len(plaintext),
                        "Plaintext (utf-8)": plaintext.decode(errors="replace")
                    }
                except Exception as e:
                    # fallback demo: encrypt+decrypt the provided plaintext
                    if not message_bytes:
                         message_bytes = b"Default message for empty input"

                    t2 = now()
                    ciphertext = public_key.encrypt(
                        message_bytes,
                        padding.OAEP(
                            mgf=padding.MGF1(algorithm=hashes.SHA256()),
                            algorithm=hashes.SHA256(),
                            label=None
                        )
                    )
                    plaintext = private_key.decrypt(
                        ciphertext,
                        padding.OAEP(
                            mgf=padding.MGF1(algorithm=hashes.SHA256()),
                            algorithm=hashes.SHA256(),
                            label=None
                        )
                    )
                    t3 = now()
                    result = {
                        "Algorithm": "RSA",
                        "Operation": "demo encrypt+decrypt (failed decrypt input)",
                        "Key Size (bits)": key_bits,
                        "Key Gen Time (s)": keygen_time,
                        "Enc+Dec Time (s)": round(t3 - t2, 6),
                        "Plaintext (bytes)": len(message_bytes),
                        "Ciphertext (bytes_raw)": len(ciphertext),
                        "Ciphertext (base64)": b64(ciphertext),
                        "Plaintext (utf-8)": plaintext.decode(errors="replace")
                    }

        # ---------- ECC (ECIES-like) flow ----------
        else:  # ECC
            # map input to curve; default P-256
            curve_map = {"224": ec.SECP224R1, "256": ec.SECP256R1, "384": ec.SECP384R1, "521": ec.SECP521R1}
            curve_key = key_size_input if key_size_input in curve_map else "256"
            curve_cls = curve_map[curve_key]

            # Generate receiver key pair (simulate receiver; in real app receiver already has key)
            t0 = now()
            receiver_priv = ec.generate_private_key(curve_cls())
            receiver_pub = receiver_priv.public_key()
            t1 = now()
            keygen_time = round(t1 - t0, 6)

            if operation == "key_agreement":
                t2 = now()
                # simulate peer ephemeral and perform ECDH both sides
                peer_priv = ec.generate_private_key(curve_cls())
                shared1 = receiver_priv.exchange(ec.ECDH(), peer_priv.public_key())
                shared2 = peer_priv.exchange(ec.ECDH(), receiver_pub)
                t3 = now()
                ok = shared1 == shared2
                # derive symmetric key (32 bytes)
                hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ecies demo")
                sym = hkdf.derive(shared1)
                result = {
                    "Algorithm": "ECC (ECDH)",
                    "Curve": f"P-{curve_key}",
                    "Key Gen Time (s)": keygen_time,
                    "Agreement Time (s)": round(t3 - t2, 6),
                    "Shared Secret (bytes_raw)": len(shared1),
                    "Symmetric Key (base64, HKDF->32b)": b64(sym),
                    "Shared Match": ok
                }

            elif operation == "encrypt":
                # Handle empty message
                if not message_bytes:
                    message_bytes = b"Default message for empty input"

                # ECIES pattern: sender generates ephemeral key, does ECDH with receiver pub,
                # derive AES key via HKDF, encrypt with AES-GCM, send: {peer_public, nonce, ciphertext}
                t2 = now()
                ephemeral_priv = ec.generate_private_key(curve_cls())
                ephemeral_pub = ephemeral_priv.public_key()

                shared = ephemeral_priv.exchange(ec.ECDH(), receiver_pub)
                hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ecies demo")
                aes_key = hkdf.derive(shared)
                aesgcm = AESGCM(aes_key)
                nonce = os.urandom(12)
                ciphertext = aesgcm.encrypt(nonce, message_bytes, None)
                t3 = now()

                # encode ephemeral public so receiver can reconstruct same shared key
                ephemeral_pub_bytes = ephemeral_pub.public_bytes(
                    encoding=serialization.Encoding.X962,
                    format=serialization.PublicFormat.UncompressedPoint
                )
                # transmitted raw bytes = len(ephemeral_pub_bytes) + len(nonce) + len(ciphertext) + len(tag=16)
                transmitted_bytes = len(ephemeral_pub_bytes) + len(nonce) + len(ciphertext)
                # Note: Transmitted (chars_base64_total) is an estimate, ignoring JSON overhead
                transmitted_b64_len = len(b64(ephemeral_pub_bytes)) + len(b64(nonce)) + len(b64(ciphertext))

                payload = {
                    "ephemeral_pub_b64": b64(ephemeral_pub_bytes),
                    "nonce_b64": b64(nonce),
                    "ciphertext_b64": b64(ciphertext)
                }

                result = {
                    "Algorithm": "ECC (ECIES-style)",
                    "Curve": f"P-{curve_key}",
                    "Key Gen Time (s)": keygen_time,
                    "Agree+Enc Time (s)": round(t3 - t2, 6),
                    "Plaintext (bytes)": len(message_bytes),
                    "Ciphertext (bytes_raw, includes Tag)": len(ciphertext),
                    "Nonce (bytes_raw)": len(nonce),
                    "Ephemeral Public (bytes_raw)": len(ephemeral_pub_bytes),
                    "Transmitted (bytes_raw_total)": transmitted_bytes,
                    "Transmitted (chars_base64_total)": transmitted_b64_len,
                    "Payload_JSON": json.dumps(payload, indent=2) # Use indent for better readability in textarea
                }

            elif operation == "decrypt":
                # Expect message_text contains JSON with ephemeral_pub_b64, nonce_b64, ciphertext_b64
                if not message_text.strip():
                     result = {"error": "Failed to parse ECC decryption payload.", "exception": "Input message field is empty. Please run ECC Encrypt first and paste the Payload JSON."}
                else:
                    try:
                        payload = json.loads(message_text)
                        ephemeral_pub_bytes = unb64(payload["ephemeral_pub_b64"])
                        nonce = unb64(payload["nonce_b64"])
                        ciphertext = unb64(payload["ciphertext_b64"])

                        # load ephemeral public
                        ephemeral_pub = ec.EllipticCurvePublicKey.from_encoded_point(curve_cls(), ephemeral_pub_bytes)

                        t2 = now()
                        shared = receiver_priv.exchange(ec.ECDH(), ephemeral_pub)
                        hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ecies demo")
                        aes_key = hkdf.derive(shared)
                        aesgcm = AESGCM(aes_key)
                        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
                        t3 = now()

                        result = {
                            "Algorithm": "ECC (ECIES-style)",
                            "Curve": f"P-{curve_key}",
                            "Key Gen Time (s)": keygen_time,
                            "Agree+Dec Time (s)": round(t3 - t2, 6),
                            "Ciphertext (bytes_raw, includes Tag)": len(ciphertext),
                            "Plaintext (bytes)": len(plaintext),
                            "Plaintext (utf-8)": plaintext.decode(errors="replace")
                        }
                    except Exception as e:
                        result = {"error": "Failed to parse ECC decryption payload or decryption failed.", "exception": str(e)}

        # --- build small plot (optional) ---
        try:
            import plotly.graph_objs as go, plotly
            metrics, values = [], []
            if isinstance(result, dict):
                # Filter for metrics to display in the graph
                for k in ["Plaintext (bytes)", "Ciphertext (bytes_raw)", "Ciphertext (bytes_raw, includes Tag)", "Transmitted (bytes_raw_total)", "Key Gen Time (s)", "Agree+Enc Time (s)", "Agree+Dec Time (s)", "Enc Time (s)", "Dec Time (s)"]:
                    if k in result and isinstance(result[k], (int, float)):
                        metrics.append(k)
                        values.append(result[k])
            
            # Sort data for better graph comparison (time first, then size)
            time_metrics = [m for m in metrics if "(s)" in m]
            size_metrics = [m for m in metrics if "(bytes)" in m or "(bytes_raw)" in m]
            
            ordered_metrics = time_metrics + size_metrics
            ordered_values = [values[metrics.index(m)] for m in ordered_metrics]

            fig = go.Figure([go.Bar(x=ordered_metrics, y=ordered_values)]) if ordered_metrics else None
            if fig:
                fig.update_layout(title="Selected Metrics",
                                  yaxis_title="Value (s or bytes)",
                                  xaxis_tickangle=-45)
                import json as _json
                graphJSON = _json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)
        except Exception:
            graphJSON = None

    return render_template("index.html", result=result, graphJSON=graphJSON)


if __name__ == "__main__":
    app.run(debug=True)