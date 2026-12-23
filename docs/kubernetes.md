# Kubernetes deployment

The chart runs one NocTower process with a ReadWriteOnce data volume, a Recreate deployment strategy and a ClusterIP service. SQLite requires a single writer instance. Use a dedicated namespace with a storage class that provisions RWO volumes. The static manifest is the default Helm rendering. The verification record tracks cluster smoke-test status. [Verification](phase-a-verification.md)

## Install

Build the image from this checkout and push it to a registry your cluster can reach. Substitute the image repository, tag and HTTPS hostname that you control. Keep the external files for the encryption key and scrape token in your secret manager. The encryption key must be the original key when restoring existing data.

```sh
kubectl create namespace noctower
kubectl -n noctower create secret generic noctower-secrets \
  --from-file=secret-key=/secure/noctower-secret-key \
  --from-file=metrics-token=/secure/noctower-metrics-token
helm upgrade --install noctower deploy/helm/noctower -n noctower \
  --set image.repository=registry.example.net/ops/noctower \
  --set-string image.tag=0.2.0 --set publicURL=https://noc.example.net \
  --wait
kubectl -n noctower get deployments,pods,pvc,services
```

Use independently generated random values of at least 32 characters for a fresh installation. The defaults use the image `noctower:local` and the existing secret `noctower-secrets`. The container reads both values from mounted files. Supply TLS through your ingress or trusted reverse proxy. Configure ingress network access before exposing the service. [Chart values](../deploy/helm/noctower/values.yaml)

For a static deployment, render your values with `helm template noctower deploy/helm/noctower -f values.yaml` and apply the result in the selected namespace. Compare the supplied default manifest with the unmodified chart using `helm template noctower deploy/helm/noctower | diff - deploy/kubernetes/noctower.yaml`. [Default manifest](../deploy/kubernetes/noctower.yaml)

## Network and privileges

The default network policy accepts HTTP from pods in the same namespace labelled `noctower-client=true`. It allows DNS to labelled CoreDNS pods in `kube-system`. Set `monitorCIDRs` to the destinations your operators may measure. The chart applies those CIDRs to both the pod policy and the process allowlist. Set tenant scopes in NocTower when sharing an instance. Configure additional egress explicitly for notification endpoints. A CNI that implements NetworkPolicy is required for enforcement. Kubelet probes and port forwarding do not demonstrate enforcement.

The standard image carries the Linux `NET_RAW` file capability and the chart grants it to support continuous MTR. Use a namespace policy that permits this capability. For a restricted namespace, build `docker build --target restricted`, publish that image under its own tag and select it together with `rawICMP=false`. This removes the capability and disables privilege escalation. Raw-socket MTR then reports its permission requirement.

## Upgrade and recovery

Keep the encryption key and a consistent cold backup of the complete volume. Scale the deployment to zero before copying the volume. Helm retains the PVC during uninstall. For a schema downgrade, restore the pre-upgrade volume and key together with the matching older image. A Helm rollback alone does not reverse SQLite migrations. [Recovery guide](disaster-recovery.md)

On the disposable `kind` cluster, `scripts/kind-smoke.sh standard` and `scripts/kind-smoke.sh restricted` check readiness, authenticated metrics, the reported raw-socket capability and persistence across a pod replacement. The restricted test labels its namespace to enforce the Kubernetes restricted profile. Run it only on the named test context after loading the local image. [CI workflow](../.github/workflows/ci.yml)
