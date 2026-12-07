"""Checks if the audit log has been tampered with."""
import json, hashlib, sys

filename = sys.argv[1] if len(sys.argv) > 1 else "server_audit.log"
prev_hash = "0" * 64
ok = True
line_no = 0

for line_no, line in enumerate(open(filename), start=1):
    entry = json.loads(line)
    stored_hash = entry.pop("hash") # Separate the hash from the data
    
    if entry["prev_hash"] != prev_hash:
        print(f"TAMPERING DETECTED at line {line_no}: Chain is broken!")
        ok = False
        break
        
    # Recalculate hash
    recalculated = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
    if recalculated != stored_hash:
        print(f"TAMPERING DETECTED at line {line_no}: Entry content was modified!")
        ok = False
        break
        
    prev_hash = stored_hash

if ok:
    print(f"LOG INTEGRITY OK - {line_no} entries verified, no tampering found.")