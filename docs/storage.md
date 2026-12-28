# Storage

Slow storage is one of the most common reasons why Windows VMs crash. If a single disk request takes more than
60 seconds, the virtio driver gives up, and Windows can stop
([KCS-7132512](https://access.redhat.com/solutions/7132512)).

## When storage is slow

1. Find the affected disks. The alert names the VM and the disk. This lists all disks at or above 0.5 seconds:

   ```bash
   oc -n openshift-monitoring exec -c prometheus prometheus-k8s-0 -- \
     promtool query instant http://localhost:9090 'bsod:vmi_disk_latency:worst_1h >= 0.5'
   ```

2. Compare them. If all are on one node, check that node and its network. If all use one storage class, check
   that storage system, for example for a failover or a rebuild.
3. Check that the volumes use the right storage class for their load.
4. Move disks from SATA to VirtIO ([Gate 25](gate-reference.md#gate-25-disks-on-the-sata-bus)).
5. For NetApp storage over NFS, see [below](#nfs-with-netapp-trident).
6. To buy time, raise `IoTimeoutValue` in Windows to between 180 and 600 seconds.
   [The collector](guest-collection.md#fix-windows-settings) sets 300. This does not solve the problem.

## Two scales

| Where | Limits | Measures |
|-------|--------|----------|
| Alerts and Gate 11 | 0.5 s (warning), 1 s (critical), 5 s for a short peak | Average per request, seen from the cluster |
| Offline analysis of must-gather data | 50 ms (warning), 500 ms (failure) | Latency, measured inside Windows |

They measure different things. Do not compare them or copy limits from one to the other.

## Check the limits with your storage

The alert limits come from `shared/storage-latency-thresholds.json`. They were tested only partly: on a test
cluster with 15 Windows VMs on Ceph storage, the slowest reads reached 0.17 seconds while all VMs booted at the
same time. That is 3 times below the warning. **Writes, normal production load and a real storage failure were
not measured.** So check two things on your own cluster before you rely on the alerts.

### Are there false alarms?

Run this on a cluster with real load:

```bash
./scripts/cnv-storage-latency-calibrate.sh --window 7d --json calibration.json
```

It shows the usual and the highest latency of your Windows VMs, for the same numbers that the alerts use.
`--namespace <namespace>` limits it to one namespace. It gives no result if no VM is busy (0.5 requests per
second), because an idle cluster proves nothing.

| Exit code | Meaning |
|-----------|---------|
| 0 | All values are below the limits |
| 1 | A value reached the warning or critical limit |
| 2 | No result. Run it again, do not use the numbers |

- If normal load comes close to 0.5 seconds, the limit is too low for your storage, and you will get false
  alarms.
- If a VM with known problems stays far below, the limit is too high.

To change a limit, change it in `shared/storage-latency-thresholds.json` **and** in the rules of
`alerts/bsod-risk-prometheusrules.yaml`. `python3 scripts/ci/validate-shared-thresholds.py` tells you if they
do not match. Then [apply the alerts](install.md#alerts) again. Repeat the test before you run many more VMs on
the same storage.

With `windows_exporter`, you can also see the latency that Windows measures:

```bash
oc -n openshift-monitoring exec -c prometheus prometheus-k8s-0 -- \
  promtool query instant http://localhost:9090 \
  'rate(windows_logical_disk_read_seconds_total[5m]) / on(instance,vm_name,volume) rate(windows_logical_disk_reads_total[5m])'
```

### Does an alert reach you?

A quiet alert on a healthy cluster does not prove that alerting works. Create a temporary alert with a very low
limit:

```bash
cat <<'YAML' | oc apply -f -
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: bsod-latency-canary-temporary
  namespace: openshift-cnv
spec:
  groups:
    - name: bsod-latency-canary
      rules:
        - alert: BSODRisk_StorageLatencyCanary
          expr: bsod:vmi_disk_latency:avg_1h >= 0.001
          for: 0m
          labels: {severity: info, bsod_domain: storage}
          annotations: {summary: "CANARY -- storage alerting path is functional"}
YAML
```

Wait about a minute. The alert must fire, name the VM and the disk, and arrive where you receive your alerts:

```bash
oc -n openshift-monitoring exec -c prometheus prometheus-k8s-0 -- \
  promtool query instant http://localhost:9090 'ALERTS{alertname="BSODRisk_StorageLatencyCanary"}'
```

Then delete it. It can still show up in queries for a few minutes.

```bash
oc delete prometheusrule bsod-latency-canary-temporary -n openshift-cnv
```

## Ceph disks for Windows

[Gate 28](gate-reference.md#gate-28-ceph-disks) reports Windows disks on Ceph RBD without the option
`krbd:rxbounce`. Find the storage classes that have it:

```bash
oc get storageclass -o json | jq -r '.items[] | select(.parameters.mapOptions // "" | contains("rxbounce")) | .metadata.name'
```

With OpenShift Data Foundation, its name ends with `-ceph-rbd-virtualization`.

**For new disks,** make it the default for VMs. It can stay beside the default storage class for containers:

```bash
oc annotate storageclass <name> storageclass.kubevirt.io/is-default-virt-class=true
```

**For existing disks,** a change of the old storage class has no effect, because each volume keeps the options from
its creation. Move the disk:

- In the web console, open the VM and choose **Actions > Migration > Storage**, if your release offers it.
- Or stop the VM, clone the disk into a new DataVolume with the right storage class, and use the clone in the VM.
  Keep the old disk until Windows runs well from the new one.

## NFS with NetApp Trident

The NFS defaults of RHEL are careful, to work everywhere. Two Red Hat articles describe better values for
Windows VMs on NetApp storage: [KCS-7144736](https://access.redhat.com/solutions/7144736) and
[KCS-7144746](https://access.redhat.com/solutions/7144746).

**These are starting points, not fixed values. Confirm them with NetApp support for your system.** They improve
speed. The articles do not say that the defaults crash Windows, so no gate checks them.

Do steps 1 and 2, then measure again. Do step 3 only if the VMs are still too slow.

### Step 1: More connections

Set `nconnect=8`, either in the `TridentBackendConfig`:

```yaml
kind: TridentBackendConfig
spec:
  nfsMountOptions: sec=sys,nconnect=8
```

or in the `StorageClass`, as `mountOptions: [sec=sys, nconnect=8]`. You cannot change `mountOptions` of an
existing `StorageClass`: delete it and create it again **with the same name**.

Then restart the nodes, so that they drop their old mounts. Live-migrate running VMs, or stop and start them.
You do not need to change volumes or VMs.

### Step 2: NFS settings of the nodes

A systemd unit (`nfs-slot-tuning.service`) loads the kernel modules `sunrpc` and `nfs` and sets two values on
each node:

| Setting | Value | Meaning |
|---------|-------|---------|
| `/sys/module/nfs/parameters/max_session_slots` | `1024` | How many requests the node asks for per NFSv4.1 session. 1024 is the highest possible value. The server decides how many it gives; ONTAP often gives about 180. No effect with NFS 4.0 or 3 |
| `/sys/module/sunrpc/parameters/tcp_max_slot_table_entries` | `128` | Limit of requests per TCP connection. This is **lower** than the default of 65536, but still much more than needed |

[KCS-7144746](https://access.redhat.com/solutions/7144746) has the complete files
`mc-nfs-tuning-worker.yaml` and `mc-nfs-tuning-master.yaml`.

1. Plan a maintenance window: each change restarts all nodes of a pool, one after the other. Check that no
   `PodDisruptionBudget` blocks the drain.
2. Apply the file for the workers. Wait until `oc get mcp worker` shows `UPDATED=True` and `DEGRADED=False`.
3. Apply the file for the masters.

To undo it, delete both with `oc delete machineconfig`, the workers first, one pool at a time.

### Step 3: ONTAP server, in small steps

The ONTAP option `-v4.x-session-num-slots` sets how many requests the server allows per NFSv4.1 session (1 to
2000, default 180). It needs advanced privilege and applies to one SVM. The lower value of node and server
counts, so step 2 alone changes little until the server allows more.

Every session uses memory of the ONTAP server. So raise the value slowly, and check the server after each step:

| Step | Value | Command |
|------|-------|---------|
| 0 | 180 (default) | Change nothing, start monitoring |
| 1 | 256 | `vserver nfs modify -vserver <svm> -v4.x-session-num-slots 256` |
| 2 | 512 | `vserver nfs modify -vserver <svm> -v4.x-session-num-slots 512` |
| 3 | 768 | `vserver nfs modify -vserver <svm> -v4.x-session-num-slots 768` |
| 4 | 1024 | `vserver nfs modify -vserver <svm> -v4.x-session-num-slots 1024` |

The change counts only for new sessions. Existing ones keep their value until the node mounts again. To undo it,
set 180 and mount again on the nodes.

### See delays of the NFS server

On a node, this counts requests that the server delayed:

```bash
mountstats -n | grep NFSERR_DELAY
```

To see this in Prometheus for all nodes, turn on the `mountstats` collector of `node-exporter`, which is off by
default. KCS-7144746 shows the setting. The metrics start with `node_mountstats_nfs_`.
