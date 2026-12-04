import os
import hashlib

genuine_dir = r"C:\BankAPKs\genuine"

if not os.path.exists(genuine_dir):
    print(f"Directory not found: {genuine_dir}")
else:
    for filename in os.listdir(genuine_dir):
        if filename.endswith(".apk"):
            filepath = os.path.join(genuine_dir, filename)
            print(f"\n=== {filename} ===")
            try:
                with open(filepath, 'rb') as f:
                    magic = f.read(4)

                if magic != b'PK\x03\x04':
                    print("? Error: File is not a valid APK/ZIP container (Possibly corrupted or incomplete pull).")
                    continue

                # Compute SHA-256 baseline hash of the APK for registry verification
                with open(filepath, 'rb') as f:
                    file_hash = hashlib.sha256(f.read()).hexdigest()

                formatted = ':'.join(file_hash[i:i+2] for i in range(0, len(file_hash), 2)).upper()
                print(f"APK SHA-256 Fingerprint: {formatted}")

            except Exception as e:
                print(f"Error processing {filename}: {e}")
