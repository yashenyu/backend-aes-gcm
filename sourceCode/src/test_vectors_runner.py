import argparse
import os
import re
import sys
import json
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

try:
    from .aes_gcm import AES_GCM, InvalidTagException, InvalidInputException
except Exception:
    sys.path.append(os.path.dirname(__file__))
    from aes_gcm import AES_GCM, InvalidTagException, InvalidInputException


def _hex_to_bytes(value: str) -> bytes:
    value = value.strip()
    if value == '' or value == '00' * 0:
        return b''
    return bytes.fromhex(value)


def _parse_rsp_file(path: str) -> Tuple[Dict[str, str], List[Dict[str, str]]]:
    """Parse a NIST-style .rsp file."""
    header: Dict[str, str] = {}
    vectors: List[Dict[str, str]] = []
    current: Dict[str, str] = {}

    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith('#'):
                if not line and current:
                    vectors.append(current)
                    current = {}
                continue

            if line.startswith('[') and line.endswith(']'):
                content = line[1:-1]
                if '=' in content:
                    key, value = [p.strip() for p in content.split('=', 1)]
                    header[key] = value
                else:
                    header[content] = ''
                continue

            if '=' in line:
                key, value = [p.strip() for p in line.split('=', 1)]
                current[key] = value
                continue

            if line.upper() in ('FAIL', 'PASS'):
                current['Result'] = line.upper()

        if current:
            vectors.append(current)

    return header, vectors


def _infer_mode_from_filename(filename: str) -> str:
    name = filename.lower()
    if 'decrypt' in name:
        return 'decrypt'
    if 'encrypt' in name:
        return 'encrypt'
    return 'decrypt'


def _run_vector(mode: str, header: Dict[str, str], vector: Dict[str, str], impl: str = 'custom', cipher: Optional[AES_GCM] = None) -> Tuple[bool, Optional[str], Optional[Dict[str, str]]]:
    """Execute single test vector."""
    key_hex = vector.get('Key', '')
    iv_hex = vector.get('IV', '') or vector.get('Nonce', '')
    aad_hex = (
        vector.get('AAD', '') or vector.get('Adata', '') or vector.get('A', '')
    )
    pt_hex = (
        vector.get('PT', '') or vector.get('Plaintext', '') or vector.get('P', '')
    )
    ct_hex = (
        vector.get('CT', '') or vector.get('Ciphertext', '') or vector.get('C', '')
    )
    tag_hex = vector.get('Tag', '') or vector.get('TAG', '') or vector.get('T', '')

    try:
        key = _hex_to_bytes(key_hex)
        iv = _hex_to_bytes(iv_hex)
        aad = _hex_to_bytes(aad_hex)
        pt = _hex_to_bytes(pt_hex)
        ct = _hex_to_bytes(ct_hex)
        tag = _hex_to_bytes(tag_hex)
    except ValueError as ex:
        return False, f"Hex parse error: {ex}", None

    tag_len_bytes: Optional[int] = None
    if tag:
        tag_len_bytes = len(tag)
    else:
        tag_len_bits: Optional[int] = None
        for k in ('Taglen', 'TagLen', 'TcLen', 'Tlen', 'TLen'):
            if k in header:
                try:
                    tag_len_bits = int(header[k])
                    break
                except ValueError:
                    pass
        if tag_len_bits is None and 'Tlen' in vector:
            try:
                tag_len_bits = int(vector['Tlen'])
            except ValueError:
                pass
        if tag_len_bits is not None:
            tag_len_bytes = tag_len_bits // 8
    
    if tag_len_bytes is None:
        tag_len_bytes = 16
    
    if tag_len_bytes not in (16, 15, 14, 13, 12, 8, 4):
        return False, f"Invalid tag length: {tag_len_bytes} bytes (must be 4, 8, 12, 13, 14, 15, or 16)", None

    if mode == 'decrypt' and (not tag) and ct and len(ct) >= tag_len_bytes:
        tag = ct[-tag_len_bytes:]
        ct = ct[:-tag_len_bytes]

    if impl == 'custom':
        try:
            if cipher is None:
                cipher = AES_GCM(key, enable_persistent_iv=False)
                cipher.set_enforce_iv_uniqueness(False)
            
        except InvalidInputException as ex:
            return False, f"Invalid key: {ex}", None

    expected_fail = vector.get('Result', '').upper() == 'FAIL' or vector.get('FAIL', '').upper() == 'TRUE'

    try:
        if mode == 'encrypt':
            if impl == 'custom':
                out = cipher.encrypt(iv, pt, aad, tag_len_bytes=tag_len_bytes)
                out_ct = out[:-tag_len_bytes] if tag_len_bytes else out
                out_tag = out[-tag_len_bytes:] if tag_len_bytes else b''
            else:
                encryptor = Cipher(algorithms.AES(key), modes.GCM(iv, min_tag_length=tag_len_bytes), backend=default_backend()).encryptor()
                if aad:
                    encryptor.authenticate_additional_data(aad)
                out_ct = encryptor.update(pt) + encryptor.finalize()
                out_tag = encryptor.tag[:tag_len_bytes]

            if ct and out_ct != ct:
                dbg = None
                if impl == 'custom':
                    dbg = cipher.debug_vector(iv, pt, aad, tag_len_bytes=tag_len_bytes)
                return False, "CT mismatch", dbg
            if tag and out_tag != tag:
                dbg = None
                if impl == 'custom':
                    dbg = cipher.debug_vector(iv, pt, aad, tag_len_bytes=tag_len_bytes)
                return False, "Tag mismatch", dbg
            if expected_fail:
                return False, "Expected FAIL but encryption succeeded", None
            return True, None, None

        if impl == 'custom':
            combined = ct + (tag if tag else b'')
            pt_out = cipher.decrypt(iv, combined, aad, tag_len_bytes=tag_len_bytes)
        else:
            if not tag:
                return False, f"Missing Tag for decrypt (ct={len(ct)} bytes, aad={len(aad)} bytes, tag_len={tag_len_bytes})", None
            decryptor = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend()).decryptor()
            if aad:
                decryptor.authenticate_additional_data(aad)
            pt_out = decryptor.update(ct) + decryptor.finalize()

        if expected_fail:
            return False, "Expected FAIL but decryption succeeded", None
        if pt and pt_out != pt:
            dbg = None
            if impl == 'custom':
                dbg = cipher.debug_vector(iv, pt, aad, tag_len_bytes=tag_len_bytes)
            return False, "PT mismatch", dbg
        return True, None, None

    except InvalidTagException:
        if expected_fail:
            return True, None, None
        dbg = None
        if impl == 'custom':
            dbg = cipher.debug_vector(iv, pt, aad, tag_len_bytes=tag_len_bytes)
        return False, "Invalid tag", dbg
    except Exception as ex:
        if expected_fail:
            return True, None, None
        dbg = None
        if impl == 'custom':
            try:
                dbg = cipher.debug_vector(iv, pt, aad, tag_len_bytes=tag_len_bytes)
            except Exception:
                dbg = None
        return False, f"Decrypt error: {ex}", dbg


def _find_rsp_files(dir_path: str) -> List[str]:
    results: List[str] = []
    for root, _, files in os.walk(dir_path):
        for filename in files:
            if filename.lower().endswith('.rsp'):
                results.append(os.path.join(root, filename))
    results.sort()
    return results


def _analyze_test_vectors(vectors: List[Dict[str, str]]) -> Dict[str, any]:
    """Analyze test vectors to provide statistics and validation."""
    stats = {
        'total_vectors': len(vectors),
        'key_lengths': set(),
        'iv_lengths': set(),
        'tag_lengths': set(),
        'has_aad': False,
        'has_plaintext': False,
        'has_ciphertext': False
    }
    
    for vec in vectors:
        # Key lengths
        key_hex = vec.get('Key', '')
        if key_hex:
            stats['key_lengths'].add(len(_hex_to_bytes(key_hex)))
        
        # IV lengths
        iv_hex = vec.get('IV', '') or vec.get('Nonce', '')
        if iv_hex:
            stats['iv_lengths'].add(len(_hex_to_bytes(iv_hex)))
        
        # Tag lengths
        tag_hex = vec.get('Tag', '') or vec.get('TAG', '') or vec.get('T', '')
        if tag_hex:
            stats['tag_lengths'].add(len(_hex_to_bytes(tag_hex)))
        
        # Check for data presence
        if vec.get('AAD', '') or vec.get('Adata', '') or vec.get('A', ''):
            stats['has_aad'] = True
        if vec.get('PT', '') or vec.get('Plaintext', '') or vec.get('P', ''):
            stats['has_plaintext'] = True
        if vec.get('CT', '') or vec.get('Ciphertext', '') or vec.get('C', ''):
            stats['has_ciphertext'] = True
    
    return stats


def run_rsp_file(path: str, live: bool = True, limit: Optional[int] = None, impl: str = 'custom') -> Tuple[int, int, List[str]]:
    filename = os.path.basename(path)
    mode = _infer_mode_from_filename(filename)
    header, vectors = _parse_rsp_file(path)
    
    if live:
        print(f"Testing implementation: {impl}")
        print(f"Mode: {mode}")
        print(f"Total vectors: {len(vectors)}")
        
        stats = _analyze_test_vectors(vectors)
        print(f"Test vector analysis:")
        print(f"  Key lengths: {sorted(stats['key_lengths'])} bytes")
        print(f"  IV lengths: {sorted(stats['iv_lengths'])} bytes")
        print(f"  Tag lengths: {sorted(stats['tag_lengths'])} bytes")
        print(f"  Has AAD: {stats['has_aad']}")
        print(f"  Has plaintext: {stats['has_plaintext']}")
        print(f"  Has ciphertext: {stats['has_ciphertext']}")
        
        # Add pause here so user can review the analysis
        print(f"\nReady to test {len(vectors)} vectors...")
        input("Press Enter to start testing...")

    total = 0
    passed = 0
    failed_cases: List[str] = []

    num_vectors = len(vectors)
    max_count_width = len(str(num_vectors)) if num_vectors > 0 else 1

    cipher_cache: Dict[str, AES_GCM] = {}
    if impl == 'custom' and vectors:
        unique_keys = set()
        for vec in vectors:
            key_hex = vec.get('Key', '')
            if key_hex:
                unique_keys.add(key_hex)
        
        for key_hex in unique_keys:
            try:
                key_bytes = _hex_to_bytes(key_hex)
                # Disable persistent IV registry for testing to avoid delays
                cipher_cache[key_hex] = AES_GCM(key_bytes, enable_persistent_iv=False)
                cipher_cache[key_hex].set_enforce_iv_uniqueness(False)
            except Exception as e:
                print(f"Warning: Could not create cipher for key {key_hex[:16]}...: {e}")

    # For each test vector:
    for idx, vec in enumerate(vectors):
        if limit is not None and total >= limit:
            break
        total += 1
        cnt = vec.get('Count', str(idx))
        if live:
            prefix = f"[{idx + 1:{max_count_width}d}/{num_vectors}] {filename} Count={cnt} ... "
            print(prefix, end='', flush=True)
        
        key_hex = vec.get('Key', '')
        if impl == 'custom':
            if key_hex not in cipher_cache:
                try:
                    key_bytes = _hex_to_bytes(key_hex)
                    cipher = AES_GCM(key_bytes, enable_persistent_iv=False)
                    cipher.set_enforce_iv_uniqueness(False)
                    cipher_cache[key_hex] = cipher
                except Exception as e:
                    print(f"Error creating cipher for key {key_hex[:16]}...: {e}")
                    failed_cases.append(f"{filename}#Count={cnt}: Cipher creation failed: {e}")
                    if live:
                        print(f"FAIL (Cipher creation failed)")
                    continue
            else:
                cipher = cipher_cache[key_hex]
        else:
            cipher = None
        
        ok, err, dbg = _run_vector(mode, header, vec, impl=impl, cipher=cipher)
        
        if ok:
            passed += 1
            if live:
                print("OK")
        else:
            failed_cases.append(f"{filename}#Count={cnt}: {err}")
            if live:
                print(f"FAIL ({err})")
                details = {
                    'header': header,
                    'vector': vec,
                    'impl': impl,
                    'error': err
                }
                if dbg:
                    details['debug'] = dbg
                print(json.dumps(details, indent=2))

    if live and impl == 'custom':
        unique_keys = len(cipher_cache)
        print(f"\nTest statistics:")
        print(f"  Unique keys tested: {unique_keys}")
        print(f"  Cipher instances created: {unique_keys}")
    
    return total, passed, failed_cases
    
def run_rsp_suite(dir_path: str, live: bool = True, limit: Optional[int] = None, impl: str = 'custom') -> int:
    total = 0
    passed = 0
    failed_cases: List[str] = []

    files = _find_rsp_files(dir_path)
    if not files:
        print("No .rsp files found.")
        return 1

    if live:
        print(f"Testing implementation: {impl}")
        print(f"Found {len(files)} test vector files")
        print(f"Directory: {dir_path}")

    for path in files:
        if live:
            print(f"\nRunning: {os.path.basename(path)}")
        t, p, fails = run_rsp_file(path, live=live, limit=limit, impl=impl)
        total += t
        passed += p
        failed_cases.extend(fails)

    print(f"\nVectors: {total}, Passed: {passed}, Failed: {total - passed}")
    if failed_cases:
        print("First 20 failures:")
        for msg in failed_cases[:20]:
            print(f" - {msg}")
    return 0 if total == passed else 1


def main():
    print("=" * 60)
    print("AES-GCM NIST Test Vector Validator")
    print("=" * 60)
    print()
    
    # Check if command line arguments were provided
    if len(sys.argv) > 1:
        # Run with command line arguments
        run_command_line_mode()
    else:
        # Run interactive menu mode
        run_interactive_mode()


def get_test_vectors_dir():
    """Get the test vectors directory, handling both development and compiled modes."""
    # First, try to find the bundled test vectors (compiled executable mode)
    if getattr(sys, 'frozen', False):
        # Running as compiled executable
        base_path = sys._MEIPASS
        bundled_dir = os.path.join(base_path, 'testVectors')
        if os.path.exists(bundled_dir):
            return bundled_dir
    
    # Fall back to development mode (relative path)
    dev_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'testVectors')
    if os.path.exists(dev_dir):
        return dev_dir
    
    # If neither exists, return current directory
    return os.getcwd()


def run_command_line_mode():
    """Handle command line argument mode."""
    parser = argparse.ArgumentParser(
        description='Validate AES-GCM implementation against NIST test vectors',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                    # Interactive menu mode
  %(prog)s --file gcmDecrypt128.rsp  # Test specific file
  %(prog)s --impl crypto     # Test with reference implementation
  %(prog)s --limit 100       # Quick test (100 vectors max)
        """
    )
    parser.add_argument('--dir', 
                       default=get_test_vectors_dir(),
                       help='Directory containing .rsp files (default: bundled testVectors)')
    parser.add_argument('--file', 
                       help='Test specific .rsp file (filename or full path)')
    parser.add_argument('--no-live', 
                       action='store_true', 
                       help='Disable real-time test output')
    parser.add_argument('--limit', 
                       type=int, 
                       help='Limit number of vectors per file (useful for quick testing)')
    parser.add_argument('--impl', 
                       choices=['custom', 'crypto'], 
                       default='custom', 
                       help='Implementation to test: custom (your code) or crypto (reference)')
    args = parser.parse_args()
    
    live = not args.no_live

    if args.file:
        path = args.file
        if not os.path.isabs(path) and not os.path.exists(path):
            candidate = os.path.join(args.dir, args.file)
            if os.path.exists(candidate):
                path = candidate
        
        if not os.path.exists(path):
            print(f"File not found: {path}")
            print("Make sure the file exists or check the --dir parameter")
            raise SystemExit(1)
        
        print(f"Testing single file: {os.path.basename(path)}")
        print("-" * 40)
        
        total, passed, failures = run_rsp_file(path, live=live, limit=args.limit, impl=args.impl)
        
        print(f"\nResults Summary:")
        print(f"  Total vectors: {total}")
        print(f"  Passed: {passed}")
        print(f"  Failed: {total - passed}")
        print(f"  Success rate: {(passed/total*100):.1f}%" if total > 0 else "  Success rate: N/A")
        
        if failures:
            print(f"\nFirst {min(20, len(failures))} failures:")
            for msg in failures[:20]:
                print(f"  - {msg}")
            if len(failures) > 20:
                print(f"  ... and {len(failures) - 20} more failures")
        
        raise SystemExit(0 if total == passed else 1)

    print(f"\nTesting all files in directory: {args.dir}")
    print("-" * 50)
    
    exit_code = run_rsp_suite(args.dir, live=live, limit=args.limit, impl=args.impl)
    
    if exit_code == 0:
        print("\nAll tests completed successfully!")
    else:
        print("\nSome tests failed. Check the output above for details.")
    
    raise SystemExit(exit_code)


def run_interactive_mode():
    """Run the interactive menu mode."""
    default_dir = get_test_vectors_dir()
    
    while True:
        # Get available files for dynamic menu
        files = _find_rsp_files(default_dir)
        
        if not files:
            print(f"\nNo .rsp files found in: {default_dir}")
            print("Make sure test vectors are available.")
            input("Press Enter to continue...")
            continue
        
        print("\n" + "=" * 60)
        print("AES-GCM NIST Test Vector Validator - Main Menu")
        print("=" * 60)
        print()
        print("1. Test all RSP files")
        
        # Dynamically show available files
        for idx, path in enumerate(files):
            filename = os.path.basename(path)
            print(f"{idx + 2}. Test {filename}")
        
        print(f"{len(files) + 2}. Exit")
        print()
        
        max_choice = len(files) + 2
        choice = input(f"Enter your choice (1-{max_choice}): ").strip()
        
        try:
            choice_num = int(choice)
            if choice_num == 1:
                test_all_files(default_dir)
            elif choice_num == max_choice:
                print("Exiting...")
                break
            elif 2 <= choice_num <= len(files) + 1:
                # Test specific file
                file_idx = choice_num - 2
                path = files[file_idx]
                filename = os.path.basename(path)
                
                print(f"\nTesting file: {filename}")
                print("-" * 40)
                
                total, passed, failures = run_rsp_file(path, live=True, limit=None, impl='custom')
                
                print(f"\nResults Summary:")
                print(f"  Total vectors: {total}")
                print(f"  Passed: {passed}")
                print(f"  Failed: {total - passed}")
                print(f"  Success rate: {(passed/total*100):.1f}%" if total > 0 else "  Success rate: N/A")
                
                if failures:
                    print(f"\nFirst {min(20, len(failures))} failures:")
                    for msg in failures[:20]:
                        print(f"  - {msg}")
                    if len(failures) > 20:
                        print(f"  ... and {len(failures) - 20} more failures")
            else:
                print(f"Invalid choice. Please enter a number between 1 and {max_choice}.")
        except ValueError:
            print(f"Please enter a valid number between 1 and {max_choice}.")
        
        input("\nPress Enter to continue...")


def test_all_files(test_dir):
    """Test all files in the specified directory."""
    print(f"\nTesting all files in directory: {test_dir}")
    print("-" * 50)
    
    exit_code = run_rsp_suite(test_dir, live=True, limit=None, impl='custom')
    
    if exit_code == 0:
        print("\nAll tests completed successfully!")
    else:
        print("\nSome tests failed. Check the output above for details.")


if __name__ == '__main__':
    main()

# Usage Examples:
#   python -m src.test_vectors_runner                    # Interactive menu mode
#   python -m src.test_vectors_runner --file gcmDecrypt128.rsp  # Test specific file
#   python -m src.test_vectors_runner --impl crypto     # Test with reference implementation
#   python -m src.test_vectors_runner --limit 100       # Quick test (100 vectors max)