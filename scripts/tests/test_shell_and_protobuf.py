import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.dirname(TESTS_DIR)
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from narwhal_core import constants


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _encode_stat_frame(name: str, val: int) -> bytes:
    nb = name.encode("utf-8")
    stat_inner = b"\x0a" + _encode_varint(len(nb)) + nb + b"\x10" + _encode_varint(val)
    resp = b"\x0a" + _encode_varint(len(stat_inner)) + stat_inner
    return b"\x00" + struct.pack(">I", len(resp)) + resp


def _find_posix_tools():
    sh_bin = None
    for cand in (
        r"C:\Program Files\Git\usr\bin\sh.exe",
        r"C:\Program Files\Git\bin\sh.exe",
        shutil.which("sh"),
    ):
        if cand and os.path.isfile(cand):
            sh_bin = cand
            break
    if not sh_bin:
        return None, None, None
    d = os.path.dirname(sh_bin)
    awk_bin = os.path.join(d, "awk.exe") if os.path.isfile(os.path.join(d, "awk.exe")) else shutil.which("awk")
    od_bin = os.path.join(d, "od.exe") if os.path.isfile(os.path.join(d, "od.exe")) else shutil.which("od")
    return sh_bin, awk_bin, od_bin


class TestShellTemplatesAndProtobuf(unittest.TestCase):
    def test_report_traffic_v17_markers(self):
        s = constants.REPORT_TRAFFIC_SCRIPT
        self.assertIn("Narwhal-Metrics/1.7", s)
        self.assertIn("collect_bad_wal_count", s)
        self.assertIn("memory.max", s)
        self.assertIn("TMP_HEX", s)
        self.assertIn("^[A-Za-z0-9_.-]{1,32}$", s)
        self.assertIn(".collect.lock", s)
        self.assertIn(".report.lock", s)
        self.assertIn('"sb_alive":false', s)
        self.assertIn("grep -Eq '\"ok\":[[:space:]]*false'", s)
        self.assertIn("compute_immutable_boot_ts", s)
        self.assertIn("/proc/stat", s)
        self.assertIn("/proc/1/stat", s)

    def test_standalone_templates_sh_syntax(self):
        sh_bin, _, _ = _find_posix_tools()
        if not sh_bin:
            self.skipTest("No POSIX sh found on host")
        for fname in ("report-traffic.sh", "boot-hardening.sh", "trim-singbox-log.sh", "openrc-sing-box.init"):
            fpath = os.path.join(constants.TEMPLATES_DIR, fname)
            self.assertTrue(os.path.isfile(fpath), f"Missing template: {fpath}")
            p = subprocess.run([sh_bin, "-n", fpath], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, f"sh -n failed on {fname}: {p.stderr}")

    def test_protobuf_awk_decoder_valid_and_malformed_frames(self):
        sh_bin, awk_bin, od_bin = _find_posix_tools()
        if not (sh_bin and awk_bin and od_bin):
            self.skipTest("No POSIX sh/awk/od found on host")

        s = constants.REPORT_TRAFFIC_SCRIPT
        i0 = s.index("awk '\n") + len("awk '\n")
        i1 = s.index("\n' \"$TMP_HEX\"", i0)
        awk_prog = s[i0:i1]

        with tempfile.TemporaryDirectory() as td:
            awk_file = os.path.join(td, "decode.awk")
            with open(awk_file, "w", encoding="utf-8", newline="\n") as f:
                f.write(awk_prog)

            def run_decode(raw_bytes: bytes):
                bin_p = os.path.join(td, "f.bin")
                hex_p = os.path.join(td, "f.hex")
                with open(bin_p, "wb") as bf:
                    bf.write(raw_bytes)
                od_p = subprocess.run([od_bin, "-An", "-tx1", "-v", bin_p], capture_output=True, text=True)
                self.assertEqual(od_p.returncode, 0)
                with open(hex_p, "w", encoding="utf-8", newline="\n") as hf:
                    hf.write(od_p.stdout)
                return subprocess.run([awk_bin, "-f", awk_file, hex_p], capture_output=True, text=True)

            valid = (
                _encode_stat_frame("user>>>u_admin>>>traffic>>>uplink", 123456)
                + _encode_stat_frame("user>>>u_admin>>>traffic>>>downlink", 654321)
                + _encode_stat_frame("user>>>u_1.hk>>>traffic>>>downlink", 999)
                + _encode_stat_frame("user>>>bad/uid>>>traffic>>>downlink", 555)
            )
            r_ok = run_decode(valid)
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            lines = sorted(ln.strip() for ln in r_ok.stdout.splitlines() if ln.strip())
            self.assertEqual(lines, ["u_1.hk\t0\t999", "u_admin\t123456\t654321"])

            # Compressed frame (comp=1) must fail non-zero
            r_comp = run_decode(b"\x01" + struct.pack(">I", 2) + b"\x00\x00")
            self.assertNotEqual(r_comp.returncode, 0)

            # Truncated frame must fail non-zero
            r_trunc = run_decode(_encode_stat_frame("user>>>u_admin>>>traffic>>>uplink", 123456)[:-3])
            self.assertNotEqual(r_trunc.returncode, 0)

            # 0-byte empty gRPC response must fail non-zero (prevent false GRPC_OK=1 heartbeat)
            r_empty = run_decode(b"")
            self.assertNotEqual(r_empty.returncode, 0)


if __name__ == "__main__":
    unittest.main()
