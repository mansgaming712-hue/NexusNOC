# Kubernetes

**Status: no manifests or Helm chart are shipped in 0.1, and NexusNOC hasn't been tested on Kubernetes.** This page
describes what a deployment needs so you can write your own; tested manifests are on the [roadmap](../ROADMAP.md).

## Requirements

- **One replica.** NexusNOC 0.1 uses an embedded SQLite database and must not run twice against the same volume. Use a
  `StatefulSet` or a `Deployment` with `replicas: 1` and `strategy: Recreate`.
- **A ReadWriteOnce volume** mounted at `/data`.
- **`NET_RAW`** for ICMP and MTR. Pod Security Admission's `restricted` profile doesn't allow adding capabilities, so the
  namespace needs `baseline`, or run without ICMP and MTR.
- **No `allowPrivilegeEscalation: false`** if you want ICMP and MTR: like Docker's `no-new-privileges`, it stops the
  binary's file capability from applying.

## Sketch

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata: { name: nexusnoc }
spec:
  replicas: 1
  serviceName: nexusnoc
  selector: { matchLabels: { app: nexusnoc } }
  template:
    metadata: { labels: { app: nexusnoc } }
    spec:
      securityContext: { runAsUser: 10001, runAsGroup: 10001, fsGroup: 10001, runAsNonRoot: true }
      containers:
        - name: nexusnoc
          image: nexusnoc:0.1.0          # build and push it to your registry
          args: ["serve"]
          ports: [{ containerPort: 8080 }]
          env:
            - { name: NEXUSNOC_PUBLIC_URL, value: "https://noc.example.com" }
            - { name: NEXUSNOC_SECRET_KEY_FILE, value: /secrets/secret-key }
          securityContext:
            readOnlyRootFilesystem: true
            capabilities: { drop: ["ALL"], add: ["NET_RAW"] }
          readinessProbe: { httpGet: { path: /readyz, port: 8080 } }
          livenessProbe: { httpGet: { path: /healthz, port: 8080 } }
          volumeMounts:
            - { name: data, mountPath: /data }
            - { name: tmp, mountPath: /tmp }
            - { name: secrets, mountPath: /secrets, readOnly: true }
      volumes:
        - { name: tmp, emptyDir: { medium: Memory, sizeLimit: 16Mi } }
        - { name: secrets, secret: { secretName: nexusnoc } }
  volumeClaimTemplates:
    - metadata: { name: data }
      spec: { accessModes: ["ReadWriteOnce"], resources: { requests: { storage: 5Gi } } }
```

Put an Ingress with TLS in front of the Service, and list the ingress controller's pod network in
`NEXUSNOC_TRUSTED_PROXIES` so client addresses are logged correctly.
