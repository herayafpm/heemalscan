# Running the HS027 Benchmark

> [Bahasa Indonesia](README.md) | **English**

The runner uses `.deb` installations on six Ubuntu 26.04 amd64 VMs. The central server gets 2 vCPU and 4 GiB RAM. Five agents each get 2 vCPU and 2 GiB RAM. Each VM has a virtual 24 GiB disk. SSH is forwarded only to the host loopback, while inter-VM networking uses multicast on loopback. The application runs with the packaged systemd units and mTLS.

## Prepare the lab

Use a Linux host with KVM, QEMU, `cloud-localds`, `genisoimage`, Python 3, OpenSSH, OpenSSL, and curl. Prepare a verified official Ubuntu 26.04 amd64 cloud image, plus a directory of PostgreSQL 18 `.deb` packages and their dependencies for offline installation on that image. Choose a new fixture directory on a private filesystem. The runner writes lab keys, VM disks, and results to that directory.

Build artifacts from the repository root according to the [installation guide](../../docs/en/INSTALLATION.md). Prepare `dist/deb/` and the `heemalscan-license-issuer` and `heemalscan-update-package` executables in `dist/issuer/linux-amd64/`.

```sh
npm run build:linux
npm run build-issuer:linux
npm run package:deb
bash tests/benchmark/start-lab.sh "$UBUNTU_IMAGE" "$FIXTURE_DIR" "$POSTGRES_DEBS"
```

The last command keeps the VMs running. After `Lab ready`, run the following from another terminal.

```sh
bash tests/benchmark/prepare-center.sh "$FIXTURE_DIR"
python3 -B tests/benchmark/run.py --disposable "$FIXTURE_DIR" setup
python3 -B tests/benchmark/run.py --disposable "$FIXTURE_DIR" cold
python3 -B tests/benchmark/run.py --disposable "$FIXTURE_DIR" large
```

`setup` creates an admin with MFA, activates a five-agent fixture license, imports signed rules, and enrolls agents. `cold` runs a full scan on five targets of 10,000 files each. `large` runs the small cache test, serial and burst local upload, connection recovery, and then a 100,000-file scan. The quarantine test uses two SHA-256 signatures marking inert text at 41 B and 1 MiB. The phase also measures quota responses for dashboard upload bursts. Run `cache` or `uploads` separately after `cold` if you want to see those phase results first.

Raw numbers are stored in `result.json`. Use the [HS027 report](../../docs/en/BENCHMARK.md) for metric definitions. Keep `result.json` if needed, then create a `stop` file to stop the VMs. The lab directory also contains temporary credentials that should be discarded after testing.
