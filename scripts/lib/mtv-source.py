#!/usr/bin/env python3
"""Turn what MTV knows about a source VM into input for the BSOD checks.

Reads either the /tmp/hook/workload.yml MTV gives a hook, or the same VM from
the MTV inventory (JSON), plus the migration Plan. Prints one JSON document:

  vm        a KubeVirt VirtualMachine that cnv-win-bsod-audit.sh --vm-file can
            check. For VMware this is the VM MTV will create, as far as the
            checks need it.
  gates     the audit gates that make sense for this source
  findings  results of the checks done here
  unavailable  settings this MTV version does not report. Never a pass.

MTV writes workload.yml with Go field names in lower case and embedded structs
as nested maps, so keys are compared in lower case and those maps are merged.
"""
import argparse
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OS_SUPPORT_PATHS = (
    os.path.join(HERE, "..", "..", "shared", "virtio-win-guest-os-support.json"),
    "/usr/share/bsod-detection/shared/virtio-win-guest-os-support.json",
)

# Embedded Go structs: containers MTV adds around the real fields.
EMBEDDED = ("vm", "vm0", "vm1", "resource")

# KubeVirt embeds these too. In workload.yml they appear as an extra level.
KUBEVIRT_INLINE = ("typemeta", "diskdevice", "volumesource", "networksource",
                   "interfacebindingmethod")
KUBEVIRT_NAMES = {name.lower(): name for name in (
    "accessCredentials autoattachGraphicsDevice autoattachMemBalloon blockMultiQueue bootOrder "
    "claimName cloudInitConfigDrive cloudInitNoCloud containerDisk cpu dataVolume "
    "dedicatedCpuPlacement deviceName emptyDisk evictionStrategy hostDevices hostDisk "
    "inferFromVolume ioThreadsPolicy kernelBoot launchSecurity macAddress maxGuest maxSockets "
    "networkInterfaceMultiqueue nodeSelector panicDevices pciAddress persistentVolumeClaim "
    "readOnly runStrategy secureBoot serviceAccount terminationGracePeriodSeconds"
).split()}
KUBEVIRT_NAMES["objectmeta"] = "metadata"

# Newest first, so "2012" never wins over a more specific match.
WINDOWS_VERSIONS = (
    (r"server.*2025", "win2k25"), (r"server.*2022", "win2k22"), (r"server.*2019", "win2k19"),
    (r"server.*2016", "win2k16"), (r"server.*2012", "win2k12"), (r"server.*2008\s*r2", "win2k8r2"),
    (r"server.*2008", "win2k8"), (r"server.*2003", "win2k3"), (r"windows\s*11", "win11"),
    (r"windows\s*10", "win10"), (r"windows\s*8\.1", "win81"), (r"windows\s*8", "win8"),
    (r"windows\s*7", "win7"), (r"windows\s*xp", "winxp"),
)
# vSphere guest IDs. "srvNext" is the release after the one it names.
WINDOWS_GUEST_IDS = (
    ("windows2022srvnext", "win2k25"), ("windows2019srvnext", "win2k22"),
    ("windows2019srv", "win2k19"), ("windows9server", "win2k16"), ("windows8server", "win2k12"),
    ("windows7server", "win2k8r2"), ("winlonghorn", "win2k8"), ("winnet", "win2k3"),
    ("windows11", "win11"), ("windows12", "win11"), ("windows9", "win10"), ("windows8", "win8"),
    ("windows7", "win7"), ("winxp", "winxp"),
)
OTHER_OS = re.compile(
    r"linux|rhel|red ?hat|centos|fedora|suse|sles|ubuntu|debian|oracle|rocky|alma|photon|"
    r"freebsd|solaris|darwin|mac ?os|esx|vmkernel|coreos|amazon", re.IGNORECASE)
# These need the older SHA-1 signed drivers (MTV's installLegacyDrivers).
NEEDS_LEGACY_DRIVERS = ("winxp", "win2k3", "win2k8", "win2k8r2", "win7")

# Gates that apply to a VM that has not moved yet. Left out are the gates about
# the running guest on the target, and the ones about changing the disk bus:
# a VM from another OpenShift cluster keeps its bus.
OPENSHIFT_GATES = "2,3,4,5,9,10,14,15,25,27"
VMWARE_GATES = "9,14,25"

VMWARE_FIELDS = {
    "guestid": "guest OS type", "firmware": "firmware", "secureboot": "Secure Boot",
    "tpmenabled": "TPM", "disks": "disks", "cpucount": "CPU count",
    "guestnamefromvmwaretools": "guest OS reported by VMware Tools",
}


def load(path):
    """Read JSON, or YAML when it is not JSON. PyYAML is only needed for YAML."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    try:
        return json.loads(text)
    except ValueError:
        import yaml
        return yaml.safe_load(text)


def lower_keys(value):
    if isinstance(value, dict):
        return {str(k).lower(): lower_keys(v) for k, v in value.items()}
    if isinstance(value, list):
        return [lower_keys(v) for v in value]
    return value


def flatten(data):
    """Merge MTV's embedded structs into one map."""
    flat = {}
    for key, value in data.items():
        if key in EMBEDDED and isinstance(value, dict):
            for inner_key, inner in flatten(value).items():
                flat.setdefault(inner_key, inner)
        else:
            flat[key] = value
    return flat


def to_kubevirt(value, keep_keys=False):
    """Restore KubeVirt's own field names, and drop fields that are not set."""
    if isinstance(value, list):
        return [to_kubevirt(v) for v in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, item in value.items():
        # Go writes unset fields as null, "" or 0.
        if item is None or item == "" or (item == 0 and not isinstance(item, bool)):
            continue
        if keep_keys:
            out[key] = item
        elif key in KUBEVIRT_INLINE and isinstance(item, dict):
            out.update(to_kubevirt(item))
        else:
            out[KUBEVIRT_NAMES.get(key, key)] = to_kubevirt(
                item, keep_keys=key in ("labels", "annotations"))
    return out


def openshift_vm(obj):
    """The source VirtualMachine as KubeVirt JSON."""
    if "metadata" not in obj:
        obj = to_kubevirt({"objectmeta": obj.get("objectmeta") or {}, "spec": obj.get("spec") or {}})
    meta = obj.get("metadata") or {}
    return {
        "apiVersion": "kubevirt.io/v1", "kind": "VirtualMachine",
        "metadata": {k: meta[k] for k in ("name", "namespace", "labels", "annotations") if k in meta},
        "spec": obj.get("spec") or {},
    }


def guest_os(vm):
    """(description, token, class) of the source guest.

    VMware Tools reports what is running. The configured name and type are what
    someone chose when creating the VM.
    """
    names = [str(vm.get(k) or "") for k in ("guestnamefromvmwaretools", "guestname")]
    guest_id = str(vm.get("guestid") or "")
    for name in names:
        for pattern, token in WINDOWS_VERSIONS:
            if re.search(pattern, name, re.IGNORECASE):
                return name, token, "windows"
        if name and OTHER_OS.search(name) and "windows" not in name.lower():
            return name, "", "other"
    for prefix, token in WINDOWS_GUEST_IDS:
        if guest_id.lower().startswith(prefix):
            return next(filter(None, names), guest_id), token, "windows"
    described = next(filter(None, names + [guest_id]), "")
    if re.search(r"windows|^win", described + " " + guest_id, re.IGNORECASE):
        return described, "windows", "windows"
    if OTHER_OS.search(guest_id):
        return described, "", "other"
    return described, "", "unidentified"


def os_support(token):
    for path in OS_SUPPORT_PATHS:
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                entries = json.load(f).get("os_support", [])
            entries = entries.values() if isinstance(entries, dict) else entries
            return next((e for e in entries
                         if re.search(e["match_pattern"], token, re.IGNORECASE)), None)
    raise OSError("virtio-win-guest-os-support.json not found")


def finding(severity, message, kcs="", stop_code="", reason=None):
    result = {"severity": severity, "gate": 0, "message": message, "kcs": kcs, "stop_code": stop_code}
    if reason:
        result["reason"] = reason
    return result


def vmware_findings(vm, plan, name, token, guest_class):
    findings = []
    # On a guest that may not be Windows, a finding is only a possible one.
    severity = "WARN" if guest_class == "windows" else "UNKNOWN"
    reason = None if guest_class == "windows" else "not-identified"

    entry = os_support(token) if token else None
    if entry:
        eol = entry.get("eol_extended_support_end") or ""
        ended = f" Microsoft support ended on {eol}." if eol and eol <= datetime.date.today().isoformat() else ""
        findings.append(finding(
            "WARN", f"{entry['display_name']} is not a certified guest on OpenShift Virtualization "
            f"(KCS-4234591).{ended} No driver or setting fixes this.", kcs="4234591"))
    if "or later" in name.lower():
        findings.append(finding(
            "UNKNOWN", f"VMware reports the guest as '{name}', so it is checked as Server 2016. "
            "If it runs Server 2025, see KCS-7125237 before moving it to AMD hosts.", reason="advisory"))
    if token in NEEDS_LEGACY_DRIVERS and plan.get("installlegacydrivers") is False:
        findings.append(finding(
            "WARN", "the Plan sets installLegacyDrivers to false, but this Windows version cannot load the "
            "standard drivers without SHA-2 support. Remove the setting so that MTV chooses.", stop_code="0x7B"))
    if plan.get("skipguestconversion") and plan.get("usecompatibilitymode") is False:
        findings.append(finding(
            severity, "the Plan copies the disks without converting the guest and uses virtio devices. Windows "
            "stops with INACCESSIBLE_BOOT_DEVICE unless the virtio-win drivers are already installed. Install "
            "them first, or set useCompatibilityMode to true.", stop_code="0x7B", reason=reason))
    if vm.get("tpmenabled"):
        findings.append(finding(
            severity, "the VM has a TPM, and MTV does not copy its contents. Suspend BitLocker and have the "
            "recovery key ready, or Windows will ask for it at first boot.", reason=reason))
    if "firmware" in vm and vm.get("firmware") not in ("bios", "efi"):
        findings.append(finding(
            "UNKNOWN", f"unexpected firmware type '{vm.get('firmware')}'. Check that the target VM uses the same "
            "firmware as the source, or Windows will not boot.", stop_code="0x7B", reason="advisory"))
    return findings


def vmware_target_vm(vm, plan, name, token):
    """The settings of the VM MTV will create that the audit gates read."""
    # Without conversion, MTV uses SATA disks unless told otherwise.
    raw_copy = bool(plan.get("skipguestconversion"))
    bus = "sata" if raw_copy and plan.get("usecompatibilitymode") is not False else "virtio"
    disks = [{"name": f"disk{i}", "disk": {"bus": bus}} for i, _ in enumerate(vm.get("disks") or [])]
    cores = max(int(vm.get("corespersocket") or 1), 1)
    sockets = max(int(vm.get("cpucount") or 1) // cores, 1)
    memory = {"guest": f"{int(vm['memorymb'])}Mi"} if vm.get("memorymb") else {}
    labels = {"vm.kubevirt.io/os": token} if token else {}
    return {
        "apiVersion": "kubevirt.io/v1", "kind": "VirtualMachine",
        "metadata": {"name": name, "namespace": "source"},
        "spec": {"template": {"metadata": {"annotations": labels}, "spec": {"domain": {
            "cpu": {"cores": cores, "sockets": sockets}, "memory": memory, "devices": {"disks": disks}}}}},
    }


def convert(workload, plan):
    source = lower_keys(workload)
    plan = lower_keys(plan.get("spec") or plan)
    vm = flatten(source)
    name, vm_id = str(vm.get("name") or ""), str(vm.get("id") or "")
    if not name:
        raise ValueError("the VM has no name")

    entry = {}
    for candidate in plan.get("vms") or []:
        ref = flatten({**candidate, **(candidate.get("ref") or {})})
        if (vm_id and ref.get("id") == vm_id) or (not ref.get("id") and ref.get("name") == name):
            entry = ref
            break
    result = {
        "name": name, "id": vm_id,
        "target_name": entry.get("targetname") or name,
        "target_namespace": plan.get("targetnamespace") or "",
        "findings": [], "unavailable": [],
    }

    if isinstance(vm.get("object"), dict):
        # The inventory API already returns KubeVirt JSON; keep its field names.
        original = workload.get("object") if isinstance(workload.get("object"), dict) else {}
        audited = openshift_vm(original if "metadata" in original else vm["object"])
        result.update(source="openshift", guest_os="", guest_class="", gates=OPENSHIFT_GATES, vm=audited)
        return result

    description, token, guest_class = guest_os(vm)
    is_vmware = "guestid" in vm or "policyversion" in vm
    result.update(
        source="vmware" if is_vmware else "other", guest_os=description, guest_class=guest_class,
        gates=VMWARE_GATES, vm=vmware_target_vm(vm, plan, name, token),
        findings=vmware_findings(vm, plan, description, token, guest_class),
        unavailable=[label for key, label in VMWARE_FIELDS.items() if key not in vm])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--workload", required=True)
    parser.add_argument("--plan", required=True)
    args = parser.parse_args()
    try:
        workload, plan = load(args.workload), load(args.plan)
        if not isinstance(workload, dict) or not isinstance(plan, dict):
            raise ValueError("empty or not a VM description")
        json.dump(convert(workload, plan), sys.stdout)
    except (OSError, ValueError, KeyError, TypeError, ImportError) as exc:
        print(f"cannot read the VM from MTV: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # yaml.YAMLError, without importing yaml here
        print(f"cannot parse the VM from MTV: {type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
