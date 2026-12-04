import os
import json
import hashlib

REGISTRY_PATH = "C:\\BankAPKs\\psb_registry.json"

# Mapping of filename prefixes to official package names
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

def get_hash(path):
    with open(path, 'rb') as f:
        h = hashlib.sha256(f.read()).hexdigest()
    return ':'.join(h[i:i+2] for i in range(0, len(h), 2)).upper()

print("=== BANKSHIELD BATCH SECURITY AUDIT ===")
for prefix, pkg_name in app_mapping.items():
    official_hash = registry.get(pkg_name)

    # Test Genuine
    gen_path = os.path.join("C:\\BankAPKs\\genuine", f"{prefix}.apk")
    twin_path = os.path.join("C:\\BankAPKs\\twins", f"{prefix}_twin.apk")

    print(f"\nTarget App: {prefix.upper()}")

    if os.path.exists(gen_path):
        gen_hash = get_hash(gen_path)
        if gen_hash == official_hash:
            print(f"  [GENUINE] ? Trusted (Matches Registry)")
        else:
            print(f"  [GENUINE] ? Mismatch against registry!")

    if os.path.exists(twin_path):
        twin_hash = get_hash(twin_path)
        if twin_hash != official_hash:
            print(f"  [TWIN]    ?? ALERT: Re-signed/Cloned APK successfully flagged!")
        else:
            print(f"  [TWIN]    ? Error: Twin matched official hash!")
