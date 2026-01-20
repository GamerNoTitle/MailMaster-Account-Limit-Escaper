import os
import re
import shutil
import struct

DLL_NAME = "mastercore.dll"
BACKUP_NAME = "mastercore.dll.bak"

def get_custom_limit():
    while True:
        try:
            val = input("[*] New limit: ").strip()
            limit = int(val)
            if 0 < limit <= 0x7FFFFFFF:
                # Translate to little-endian 4-byte representation
                return struct.pack("<I", limit)
            else:
                if limit <= 0:
                    print("[-] Please enter a positive integer.")
                else:
                    print("[-] Please enter a number less than or equal to 2147483647.")
        except ValueError:
            print("[-] Invalid input, please enter a number.")

def apply_patch():
    if not os.path.exists(DLL_NAME):
        print(f"[-] Error: {DLL_NAME} not found.")
        return

    # Get user-defined value for limits
    new_limit_bytes = get_custom_limit()
    limit_int = struct.unpack("<I", new_limit_bytes)[0]

    # Create backup
    if not os.path.exists(BACKUP_NAME):
        shutil.copy(DLL_NAME, BACKUP_NAME)
        print(f"[+] Backup created.")

    with open(DLL_NAME, "rb") as f:
        old_data = f.read()

    # Matching logic, find mov [reg], 10 ... (0-32 bytes) ... mov [reg], 100
    pattern = re.compile(b'\xC7[\x40-\x4F].\x0A\x00\x00\x00.{0,32}\xC7[\x40-\x4F].\x64\x00\x00\x00', re.DOTALL)

    new_data = bytearray(old_data)
    found_total = 0

    for match in pattern.finditer(old_data):
        block_start, block_end = match.span()
        
        # Change the limit for non-vip users
        idx_10 = new_data.find(b'\x0A\x00\x00\x00', block_start, block_end)
        if idx_10 != -1:
            new_data[idx_10 : idx_10 + 4] = new_limit_bytes
            print(f"[+] Patched limit 10 -> {limit_int} @ 0x{idx_10:X}")

        # Change the limit for vip users
        idx_100 = new_data.find(b'\x64\x00\x00\x00', block_start, block_end)
        if idx_100 != -1:
            new_data[idx_100 : idx_100 + 4] = new_limit_bytes
            print(f"[+] Patched limit 100 -> {limit_int} @ 0x{idx_100:X}")

        # Nop out the recovery call after setting 100
        search_start = idx_100 + 4
        call_offset = old_data.find(b'\xE8', search_start, search_start + 10)

        if call_offset != -1:
            print(f"[+] Found recovery CALL @ 0x{call_offset:X}, NOPing it...")
            new_data[call_offset : call_offset + 5] = b'\x90' * 5
            found_total += 1
        else:
            print(f"[-] Warning: Found limits but couldn't find CALL near 0x{idx_100:X}")

    if found_total > 0:
        with open(DLL_NAME, "wb") as f:
            f.write(new_data)
        
        print(f"\n[!] Success! {found_total} block(s) patched.")
        print(f"[!] New account limit is set to: {limit_int}\n")

        # Display changes
        print("-" * 50)
        print(f"{'Offset':<12} | {'Old':<6} | {'New':<6} | {'Note'}")
        print("-" * 50)
        for i in range(len(old_data)):
            if old_data[i] != new_data[i]:
                note = "NOP" if new_data[i] == 0x90 else "Value Change"
                print(f"0x{i:06X}     | 0x{old_data[i]:02X} | 0x{new_data[i]:02X} | {note}")
        print("-" * 50)
    else:
        print("[-] Patch failed: Logic pattern not found.")

if __name__ == "__main__":
    print("=== MailMaster Account Limit Escaper ===")
    try:
        apply_patch()
    except Exception as e:
        print(f"[-] Error: {e}")
    print("\n[+] Done.")