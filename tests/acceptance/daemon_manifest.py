import sys
from pathlib import Path
import yaml

d=yaml.safe_load(Path(sys.argv[1]).read_bytes())
assert d["kind"]=="DaemonSet" and d["metadata"]["namespace"]=="prism-monitoring"
pod=d["spec"]["template"]["spec"]
assert pod["automountServiceAccountToken"] is False and pod["nodeSelector"]=={"prism-collection":"enabled"}
c=pod["containers"][0]
assert c["env"][0]["valueFrom"]["fieldRef"]["fieldPath"]=="spec.nodeName"
assert c["volumeMounts"][0]["subPathExpr"]=="$(NODE_NAME)" and c["volumeMounts"][0]["readOnly"]
assert all("hostPath" not in volume for volume in pod["volumes"])
assert set(c["resources"]["limits"])=={"cpu","memory","ephemeral-storage"} and c["securityContext"]["readOnlyRootFilesystem"]
assert pod["volumes"][-1]["emptyDir"]["sizeLimit"]=="1Mi"
print("PASS offline YAML scope, node identity, secret projection, resource limits, bounded spool")
