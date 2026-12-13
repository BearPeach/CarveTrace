"""Measure complete CarveTrace runs on deterministic, labeled raw images."""

import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import demo


MIB = 1024 * 1024
BLOCK_MIB = 4
SIZES_MIB = (16, 64, 256)
REPEATS = 5
LIMIT_MIB = 64
SCRIPT = Path(__file__).resolve()


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(MIB), b""):
            digest.update(block)
    return digest.hexdigest()


def write_image(path, size_mib, fixture):
    """Fully write every byte; one labeled fixture begins each four-MiB block."""
    block = fixture + b"\x55" * (BLOCK_MIB * MIB - len(fixture))
    digest = hashlib.sha256()
    with path.open("xb") as raw:
        for _ in range(size_mib // BLOCK_MIB):
            raw.write(block)
            digest.update(block)
    return digest.hexdigest()


def peak_memory():
    """Return the process-lifetime high-water mark; includes mapped input pages."""
    if os.name == "nt":
        from ctypes import wintypes

        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        query = kernel.K32GetProcessMemoryInfo
        query.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD]
        query.restype = wintypes.BOOL
        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        if not query(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
            raise ctypes.WinError(ctypes.get_last_error())
        return counters.PeakWorkingSetSize
    import resource
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return rss if sys.platform == "darwin" else rss * 1024


def worker(engine_path, image, output):
    spec = importlib.util.spec_from_file_location("benchmark_engine", engine_path)
    engine = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = engine
    sys.path.insert(0, str(engine_path.parent))
    spec.loader.exec_module(engine)
    start = time.perf_counter()
    engine.carve(image, output, LIMIT_MIB)
    elapsed = time.perf_counter() - start
    peak_bytes = peak_memory()
    print(json.dumps({"seconds": elapsed, "mib_per_second": image.stat().st_size / MIB / elapsed,
                      "peak_working_set_mib": peak_bytes / MIB, "pid": os.getpid()}))


def verify(manifest_dir, image, size_mib, digest, fixture, truth):
    manifest = json.loads((manifest_dir / "manifest.json").read_text(encoding="utf-8"))
    evidence = manifest["evidence"]
    if (evidence["sha256"] != digest or evidence["size"] != size_mib * MIB or
            image.stat().st_size != size_mib * MIB or file_sha256(image) != digest):
        raise ValueError("Input digest or size differs from generated ground truth")

    expected_files, expected_rejected = {}, []
    for index in range(size_mib // BLOCK_MIB):
        base = index * BLOCK_MIB * MIB
        for obj in truth["objects"]:
            start, end = obj["extents"][0]
            if obj["recoverable"]:
                expected_files[(obj["format"], base + start)] = (
                    base + end, obj["sha256"], fixture[start:end])
            else:
                expected_rejected.append((obj["format"], base + start))
    rejected = manifest["rejected"]
    actual_rejected = [(item["format"], item["start"]) for item in rejected]
    if (sorted(actual_rejected) != sorted(expected_rejected) or
            any(not str(item["reason"]).strip() for item in rejected)):
        raise ValueError("Rejected candidates differ from generated ground truth")

    filenames = {"manifest.json"}
    recovered = manifest["recovered"]
    for rec in recovered:
        key = (rec["format"], rec["start"])
        if key not in expected_files:
            raise ValueError(f"Unexpected or repeated recovered candidate {key}")
        end, checksum, contents = expected_files.pop(key)
        name = rec["file"]
        if name != Path(name).name or name in filenames:
            raise ValueError(f"Unexpected recovery filename {name!r}")
        filenames.add(name)
        exported = (manifest_dir / name).read_bytes()
        if (end != rec["end_exclusive"] or len(contents) != rec["size"] or
                checksum != rec["sha256"] or checksum != demo.sha(exported) or exported != contents):
            raise ValueError(f"Recovered range, digest or content differs at {key}")
    if expected_files or filenames != {p.name for p in manifest_dir.iterdir()}:
        raise ValueError("Missing or unexpected output files")
    return {"verified": True, "recovered": len(recovered), "rejected": len(rejected),
            "engine_version": manifest["version"]}


def environment():
    cpu = platform.processor() or platform.machine()
    if os.name == "nt":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                cpu = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        except OSError:
            pass
    return {"os": platform.platform(), "architecture": platform.machine(),
            "cpu": cpu, "logical_cpus": os.cpu_count(), "python": sys.version,
            "implementation": platform.python_implementation(),
            "pointer_bits": 8 * ctypes.sizeof(ctypes.c_void_p)}


def run_case(engine, size_mib, fixture, truth):
    with tempfile.TemporaryDirectory(prefix="carvetrace-benchmark-") as temp:
        root = Path(temp)
        image = root / "evidence.raw"
        digest = write_image(image, size_mib, fixture)
        samples = []
        for index in range(REPEATS + 1):
            with tempfile.TemporaryDirectory(dir=root) as run_dir:
                output = Path(run_dir) / "carved"
                child = subprocess.run([sys.executable, "-B", str(SCRIPT), "_measure",
                                        str(engine), str(image), str(output)],
                                       capture_output=True, text=True)
                if child.returncode:
                    raise RuntimeError(f"Worker exited with {child.returncode}: {child.stderr}")
                sample = json.loads(child.stdout)
                sample.update(verify(output, image, size_mib, digest, fixture, truth))
                sample["trial"] = index
                samples.append(sample)
                print(f"{size_mib} MiB trial {index}/{REPEATS}: {sample['seconds']:.4f} s, verified",
                      file=sys.stderr, flush=True)
    warmup, runs = samples[0], samples[1:]
    summary = {}
    for field in ("seconds", "mib_per_second", "peak_working_set_mib"):
        values = [sample[field] for sample in runs]
        summary[field] = {"median": statistics.median(values), "min": min(values), "max": max(values)}
    return {"image_mib": size_mib, "image_sha256": digest, "warmup": warmup,
            "runs": runs, "summary": summary}


def main():
    if sys.argv[1:2] == ["_measure"]:
        worker(*map(Path, sys.argv[2:]))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, help="new JSON results file")
    parser.add_argument("--engine", type=Path, default=SCRIPT.with_name("carvetrace.py"),
                        help="carvetrace.py file to measure (or directory containing it)")
    args = parser.parse_args()
    engine = args.engine.resolve()
    if engine.is_dir():
        engine /= "carvetrace.py"
    if not engine.is_file() or engine.suffix != ".py":
        parser.error("engine must be a Python source file")
    if args.results.exists() or not args.results.parent.is_dir():
        parser.error("choose a new result filename in an existing directory")
    fixture, truth = demo.build_image()
    result = {
        "started_utc": datetime.now(timezone.utc).isoformat(), "environment": environment(),
        "engine": {"file": engine.name, "sha256": file_sha256(engine)},
        "method": {"image_sizes_mib": SIZES_MIB, "block_mib": BLOCK_MIB, "filler_hex": "55",
                   "fixture_sha256": truth["image_sha256"], "benchmark_sha256": file_sha256(SCRIPT),
                   "warmups_per_size": 1, "measured_trials_per_size": REPEATS, "max_mib": LIMIT_MIB,
                   "cache": "Warm-up, no OS cache eviction; fresh process and output per trial",
                   "timing": "perf_counter around carve() only, including evidence hashes and outputs",
                   "memory": ("Windows PeakWorkingSetSize" if os.name == "nt" else "ru_maxrss"),
                   "memory_scope": "Process-lifetime peak, including resident file mappings"},
        "cases": [],
    }
    for size in SIZES_MIB:
        result["cases"].append(run_case(engine, size, fixture, truth))
    result["engine"]["version"] = result["cases"][0]["warmup"]["engine_version"]
    result["finished_utc"] = datetime.now(timezone.utc).isoformat()
    with args.results.open("x", encoding="utf-8") as out:
        json.dump(result, out, ensure_ascii=False, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
