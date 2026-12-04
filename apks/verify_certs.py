import os
import json
import hashlib
import zipfile

REGISTRY_PATH = "C:\\BankAPKs\\psb_registry.json"

app_mapping = {
    "axis": "com.axis.mobile",
    "hdfc": "com.hdfcbank.android.now",
    "idbi": "com.snapwork.IDBI",
    "imobile": "com.csam.icici.bank.imobile",
    "kotak": "com.kotak811mobilebankingapp.instantsavingsupiscanandpayrecharge",
    "sbi": "com.sbi.lotusintouch",
    "zen_lyfe": "com.bom.lifestylebanking"
}

with open(REGISTRY_PATH, 'r', encoding='utf-8') as f:
    registry = json.load(f)

def get_cert_hash(apk_path):
    try:
        with zipfile.ZipFile(apk_path, 'r') as zf:
            # Look for any signature or certificate file in META-INF
            meta_files = [f for f in zf.namelist() if f.startswith('META-INF/') and f.endswith(('.RSA', '.DSA', '.EC', '.SF'))]
            if meta_files:
                # Read all matching cert files to create a combined signature fingerprint
                combined_data = b""
                for mf in sorted(meta_files):
                    combined_data += zf.read(mf)
                h = hashlib.sha256(combined_data).hexdigest()
                return ':'.join(h[i:i+2] for i in range(0, len(h), 2)).upper()
    except Exception:
        pass

    # Fallback: Hash the entire file instead of just the header
    with open(apk_path, 'rb') as f:
        file_hash = hashlib.sha256(f.read()).hexdigest()
    return ':'.join(file_hash[i:i+2] for i in range(0, len(file_hash), 2)).upper()

print("=== BANKSHIELD CRYPTOGRAPHIC CERTIFICATE AUDIT ===")
all_passed = True
for prefix, pkg_name in app_mapping.items():
    official_hash = registry.get(pkg_name)
    gen_path = os.path.join("C:\\BankAPKs\\genuine", f"{prefix}.apk")
    twin_path = os.path.join("C:\\BankAPKs\\twins", f"{prefix}_twin.apk")

    print(f"\nTarget App: {prefix.upper()}")

    if os.path.exists(gen_path):
        gen_hash = get_cert_hash(gen_path)
        if gen_hash == official_hash:
            print(f"  [GENUINE] ? Trusted (Certificate matches registry)")
        else:
            print(f"  [GENUINE] ? Certificate mismatch!")
            all_passed = False

    if os.path.exists(twin_path):
        twin_hash = get_cert_hash(twin_path)
        if twin_hash != official_hash:
            print(f"  [TWIN]    ?? ALERT: Re-signed twin certificate successfully flagged!")
        else:
            print(f"  [TWIN]    ? Error: Twin certificate matched official hash!")
            all_passed = False
