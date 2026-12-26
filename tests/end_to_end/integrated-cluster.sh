#!/bin/bash
# Creates and deletes only a uniquely named disposable kind cluster.
set -eu
umask 077
root=$(pwd -P)
cfg="$root/deploy/collector"
source "$root/tests/end_to_end/integrated-candidate.sh"
image="prism-collector:$version"
work=$(mktemp -d)
echo "Cluster evidence $work"
docker info >/dev/null
cd "$work"
cluster="p10-$RANDOM-$$"
export KUBECONFIG="$work/kubeconfig"
cat >kind.yaml <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
EOF
kind create cluster --name "$cluster" --config kind.yaml
trap 'kind delete cluster --name "$cluster"; rm -rf keys cert.key kubeconfig' EXIT
mkdir image keys
cp "$cfg/Dockerfile" "$wheel" image/
docker build -t "$image" image
kind load docker-image "$image" --name "$cluster"
kubectl create namespace prism-monitoring
k() { kubectl -n prism-monitoring "$@"; }
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=prism-team.prism-monitoring.svc' -addext 'subjectAltName=DNS:prism-team.prism-monitoring.svc' -keyout cert.key -out cert.pem 2>/dev/null
k create secret tls prism-tls --key=cert.key --cert=cert.pem
k create configmap prism-trust --from-file=ca.pem=cert.pem
k create configmap fixture --from-file="$cfg/cluster_fixture.py"
cat >team.yaml <<EOF
apiVersion: v1
kind: Pod
metadata: {name: prism-team, labels: {app: prism-team}}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsUser: 65532, fsGroup: 65532}
  containers:
  - name: team
    image: $image
    imagePullPolicy: Never
    command: [python, /fixture/cluster_fixture.py, central]
    readinessProbe: {tcpSocket: {port: 8443}, periodSeconds: 2}
    volumeMounts:
    - {name: fixture, mountPath: /fixture}
    - {name: data, mountPath: /data}
    - {name: tls, mountPath: /tls, readOnly: true}
  volumes:
  - {name: fixture, configMap: {name: fixture}}
  - {name: data, emptyDir: {}}
  - {name: tls, secret: {secretName: prism-tls}}
EOF
k apply -f team.yaml
k expose pod prism-team --port=8443
k wait --for=condition=Ready pod/prism-team --timeout=180s
for node in $(kind get nodes --name "$cluster"); do
    kubectl label node "$node" prism-collection=enabled
    k exec prism-team -- python /fixture/cluster_fixture.py enroll "$node" >"keys/$node"
done
k create secret generic prism-node-keys --from-file=keys
# The test adds a loopback fixture sidecar to the submitted DaemonSet.
k patch --local -f "$cfg/daemonset.yaml" --type=strategic -o yaml -p '
spec:
  template:
    spec:
      containers:
      - name: collector
        command: [python, /fixture/cluster_fixture.py, wait-node]
        volumeMounts: [{name: fixture, mountPath: /fixture}]
      - name: fixture
        image: '"$image"'
        imagePullPolicy: Never
        command: [python, /fixture/cluster_fixture.py, exporter]
        env: [{name: NODE_NAME, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}]
        volumeMounts: [{name: fixture, mountPath: /fixture}]
      volumes: [{name: fixture, configMap: {name: fixture}}]
' >fixture-daemonset.yaml
k apply -f fixture-daemonset.yaml
k rollout status ds/prism-node --timeout=180s
for i in 1 2; do k exec prism-team -- prism-worker --db /data/team.db --once; done
for i in $(seq 1 24); do
    count=$(k exec prism-team -- python /fixture/cluster_fixture.py sample-count)
    if [ "$count" -ge 3 ]; then break; fi
    sleep 5
done
k exec prism-team -- python /fixture/cluster_fixture.py verify >records.txt
k logs prism-team >shared.log
k logs -l app=prism-node -c fixture --prefix=true >nodes.log
test "$(grep -c 'shared_depth' shared.log)" -eq 1
test "$(grep -c 'node_depth' nodes.log)" -eq 2
cat records.txt
