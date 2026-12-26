# Release verification

From the submission root on the reviewed Apple Silicon macOS setup, use a loopback-capable host with Python 3.13, Chrome, the provisioned scanner fixtures and Poppler. The cluster gate also needs Docker, kind and kubectl. The scan-to-fix trial requires a local Docker engine and a provisioned `ubuntu:24.04` image.

```sh
bash host-retest.sh all-phases
bash host-retest.sh integrated-cluster
bash docs/unified/pilot-rc2/browser-retest.sh
```

Check the exit status of each driver. On the reviewed host, the all-phases and cluster drivers exited 0. The source and installed suites each passed 199 tests and wheel acceptance passed 35 checks. The dedicated browser driver passed the workspace, service and recovery scenarios at both widths. Its final scan-to-fix scenario subsequently passed in a focused Chrome rerun after the runner image was provisioned.

[Candidate checksum](unified/pilot-rc2/wheel.sha256) · [Release archives](archive/README.md)
