#!/usr/bin/env bash
# finding-text.sh -- a short title, reason and fix for every audit message.
#
# The summary of cnv-win-bsod-audit.sh and the "title"/"why"/"fix" fields of its
# --json output come from here. The full message stays in the gate itself.
#
# To add a message: add a pattern below. tests/test_audit_output.sh fails for
# any gate message that has no entry.

# _ft <title> <why> <fix>
# shellcheck disable=SC2034  # read by the caller
_ft() { FT_TITLE="$1"; FT_WHY="$2"; FT_FIX="$3"; FT_KNOWN=1; }

# finding_text <gate> <message>
# Sets FT_TITLE, FT_WHY and FT_FIX. FT_KNOWN is 0 when the message has no entry:
# the message itself is then used, never dropped.
finding_text() {
  local gate="$1" msg="$2" possible=0 val="" target="${DRIVER_BASELINE:+$DRIVER_BASELINE or later}"
  # A new pod is needed for a changed VM setting; Windows' own restart keeps the old one.
  local restart="Then run 'virtctl restart <vm>'; a restart inside Windows is not enough."
  local multiqueue_fix="${MULTIQUEUE_FIX_BASELINE:-the fixed version}"
  # Every old-driver message gives this one fix, so that following one clears the others.
  # STREAM_MAX is set only when (older) images of this release lack the fixes.
  local driver_fix="Install virtio-win ${target:+$target }from Red Hat's virtio-win ISO (KCS-7142138), then restart Windows. The newest version on the download page is fine."
  if [ -n "${STREAM_MAX:-}" ] && [ -n "${STREAM_IMAGE_FIXED:-}" ]; then
    driver_fix="$driver_fix This cluster's own virtio-win image can be too old: images from before $STREAM_IMAGE_FIXED do not have all fixes."
  elif [ -n "${STREAM_MAX:-}" ]; then
    driver_fix="$driver_fix This cluster's own virtio-win image has only $STREAM_MAX, so installing from it is not enough."
  fi
  local cores="If the VM uses an instance type, use a preference with preferredCPUTopology: cores instead."
  local collect="Collect the guest files (see NEXT STEPS), then run this audit again."
  local no_package="Windows has the virtio drivers but no virtio-win package version for them, only build numbers that this tool does not know. MTV installs drivers this way."
  local community="Windows has community (Fedora) virtio drivers, not Red Hat's. Their version numbers do not compare, so it is not known whether they have the fixes."
  local restart_guest="Restart Windows. Then collect the guest files again and run this audit again."
  if [[ "$msg" == "if this VM runs Windows: "* ]]; then
    possible=1; msg="${msg#if this VM runs Windows: }"
  fi
  FT_KNOWN=0
  FT_TITLE="${msg%% -- *}"
  FT_WHY=""; [ "$FT_TITLE" != "$msg" ] && FT_WHY="${msg#* -- }"
  FT_FIX=""

  case "$gate:$msg" in
    *:*"could not be read from the cluster"*)
      _ft "Cluster data could not be read" "${msg%% could not be read*} could not be read, so this check has no result." \
        "Check your login and read permissions, then run this audit again." ;;
    0:"VM list for namespace"*)
      _ft "Namespace could not be audited" "The list of VMs could not be read." \
        "Check that you can run 'oc get vm' in this namespace, then run this audit again." ;;
    0:"cannot read VM"*)
      _ft "VM could not be read" "The cluster did not return this VM, so nothing about it was checked." \
        "Check the VM name, the namespace and your permissions, then run this audit again." ;;
    0:*"preference "*"which could not be read"*)
      _ft "VM preference could not be read" "The VM is stopped and takes settings from a preference. Without it, some risks cannot be ruled out." \
        "Get read access to virtualmachinepreferences and virtualmachineclusterpreferences, then run this audit again." ;;
    0:*"instancetype "*"which could not be read"*)
      _ft "VM instance type could not be read" "The VM is stopped and takes its CPU and memory from an instance type. Without it, some risks cannot be ruled out." \
        "Get read access to virtualmachineinstancetypes and virtualmachineclusterinstancetypes, then run this audit again." ;;
    0:*"preference "*"does not exist on this cluster"*)
      val="${msg#*\'}"
      _ft "Preference is not on this cluster" "The VM uses preference '${val%%\'*}', which exists only on its source cluster. The settings it takes from there were not checked, and the other results assume default settings." \
        "Create the preference on this cluster, then check the VM again. Or run cnv-win-bsod-audit.sh on the source cluster." ;;
    0:*"instancetype "*"does not exist on this cluster"*)
      val="${msg#*\'}"
      _ft "Instance type is not on this cluster" "The VM uses instance type '${val%%\'*}', which exists only on its source cluster. Its CPU count and memory were not checked." \
        "Create the instance type on this cluster, then check the VM again. Or run cnv-win-bsod-audit.sh on the source cluster." ;;

    # VMs that have not been migrated yet (scripts/lib/mtv-source.py).
    0:*"is not a certified guest on OpenShift Virtualization"*)
      val=""; [[ "$msg" =~ (Microsoft support ended on [0-9-]+\.) ]] && val=" ${BASH_REMATCH[1]}"
      _ft "Windows version is not certified" "${msg%% is not a certified*} is not certified for OpenShift Virtualization.$val" \
        "Plan a move to a certified Windows version (https://access.redhat.com/articles/4234591). No driver or setting fixes this." ;;
    0:"VMware reports the guest as "*)
      _ft "Windows version is not exact" "${msg%%, so it is checked*}. It was checked as Server 2016." \
        "If the VM runs Windows Server 2025, read KCS-7125237 before you move it to AMD nodes. Current VMware Tools report the exact version." ;;
    0:"the Plan sets installLegacyDrivers to false"*)
      _ft "Plan leaves out the drivers this Windows needs" "The Plan sets installLegacyDrivers to false, but this Windows version cannot load the standard virtio drivers without SHA-2 support. It may not boot." \
        "Remove installLegacyDrivers from the Plan, so that MTV chooses the drivers." ;;
    0:"the Plan copies the disks without converting"*)
      _ft "Windows may have no disk driver after the migration" "The Plan copies the disks without converting the guest, and uses virtio disks. Without the virtio drivers, Windows stops with INACCESSIBLE_BOOT_DEVICE." \
        "Install the virtio-win drivers in the source VM first, or set useCompatibilityMode to true in the Plan." ;;
    0:"the VM has a TPM"*)
      _ft "TPM contents are not migrated" "MTV does not copy what is stored in the TPM. If the VM uses BitLocker, Windows asks for the recovery key at the first boot." \
        "Before the migration, suspend BitLocker and have the recovery key ready." ;;
    0:"unexpected firmware type "*)
      _ft "Firmware type is not known" "VMware reports ${msg%%. Check*}. Windows does not boot if the new VM uses a different firmware." \
        "Check whether the source VM uses BIOS or EFI, and that the migrated VM uses the same." ;;
    0:"target CPU not checked"*)
      _ft "CPUs of the target cluster were not checked" "The VM goes to a different cluster than this one. Windows Server 2025 and Windows 11 can crash on AMD nodes (KCS-7125237)." \
        "On the target cluster, run 'oc get nodes -L cpu-vendor.node.kubevirt.io/AMD'. If a node shows 'true', install Microsoft update KB5060829 or a later cumulative update in the source VM first. After the migration, run cnv-win-bsod-audit.sh on the target cluster." ;;
    0:"no OS label and no OS annotation"*)
      _ft "VM has no OS label and no OS annotation" "Neither a label nor an annotation says which OS the VM runs. It was checked as possibly Windows." \
        "Add both. Label the VM with vm.kubevirt.io/os=windows (or linux). Also annotate it with the same value, under spec.template.metadata.annotations. If you know the version, use it, for example windows2k22 or windows11."
      [[ "$msg" == *"looks like Windows" ]] && FT_WHY="Neither a label nor an annotation says which OS the VM runs. It looks like Windows, so it was checked as Windows." ;;
    0:"OS label but no OS annotation"*)
      _ft "VM has an OS label but no OS annotation" "The label identifies the VM as Windows, but some alerts read only the annotation and skip this VM." \
        "Annotate the VM with vm.kubevirt.io/os=windows, under spec.template.metadata.annotations. $restart" ;;
    0:"OS annotation but no OS label"*)
      _ft "VM has an OS annotation but no OS label" "The annotation identifies the VM as Windows, so this audit and the alerts work. Without the label, you cannot select VMs by OS, for example with 'oc get vm -l'." \
        "Label the VM with vm.kubevirt.io/os=windows." ;;

    1:"could not isolate boot disk"*)
      _ft "Boot disk could not be identified" "The VM does not say which disk it boots from, so the disk bus could not be checked. A disk that is not on virtio, or has no driver, can stop Windows from booting." \
        "Set bootOrder: 1 on the disk that Windows boots from." ;;
    1:"boot disk "*)
      val="${msg#boot disk }"; val="${val%% -- *}"; val="${val##*is \'}"
      _ft "Boot disk is not on virtio: do not just switch the bus" "The boot disk uses the ${val%\'} bus. If it is switched to virtio before Windows has loaded the driver, Windows fails to boot (INACCESSIBLE_BOOT_DEVICE)." \
        "Install the virtio driver first, then switch the bus in steps. Follow 'Moving a boot disk to VirtIO' in docs/virtio-win.md (KCS-7025407)." ;;
    2:"i440fx"*)
      _ft "Machine type i440fx is not supported" "OpenShift Virtualization does not support i440fx (KCS-6999469). Moving to Q35 without the virtio driver in place can stop Windows from booting." \
        "Install the virtio driver in the guest and write down any static IP settings, because Windows can see the network card as new. Then change the machine type to q35. Q35 has no IDE disks." ;;
    2:"unrecognized machine type"*)
      _ft "Machine type is not recognized" "The VM uses ${msg#unrecognized }." "Use the q35 machine type." ;;
    3:"e1000 NIC"*)
      _ft "Network card uses the e1000 model" "This is an emulated card. It is slower than virtio and uses more CPU on the node. It often comes from a migration or from a Windows preference." \
        "Unless it is intentional, install the virtio network driver (NetKVM${target:+, virtio-win $target}) and change the model to virtio. Write down any static IP settings first: Windows sees a new network card." ;;
    4:"host-passthrough"*)
      _ft "CPU model is host-passthrough" "The VM cannot live-migrate to a node with a different CPU." \
        "Set a CPU model that all your nodes support." ;;
    4:"VMs with host-model cannot"*)
      val="${msg#*: }"; val="${val%. Pin *}"
      _ft "VM cannot live-migrate from every node" "The VM gets the CPU of the node it starts on, and ${val}. If it starts there, node drains and upgrades wait for it." \
        "Set a CPU model that all your nodes support. The cpu-model.node.kubevirt.io labels on the nodes list them." ;;
    4:"only one node supports"*)
val="${msg#*: }"; val="${val%. Pin *}"
      _ft "Only one node supports the VM's CPU model" "The VM cannot live-migrate: ${val}. Node drains and upgrades wait for it." \
        "Set a CPU model that all your nodes support. The cpu-model.node.kubevirt.io labels on the nodes list them." ;;
    4:"no node supports"*)
      _ft "No node supports the VM's CPU model" "The VM cannot start on this cluster." \
        "Set a CPU model that all your nodes support. The cpu-model.node.kubevirt.io labels on the nodes list them." ;;
    4:"cpu.model is unset"*)
      _ft "CPU model is not pinned" "Without a CPU model, or with host-model, the VM gets the CPU of the node it starts on. It may then not be able to live-migrate to a node with a different CPU." \
        "If your nodes have different CPUs, set a CPU model that all of them support. The cpu-model.node.kubevirt.io labels on the nodes list them." ;;
    5:"required Hyper-V features"*)
      _ft "Some Hyper-V settings are missing" "Windows needs these settings for stable timing: ${1#*: }. Without them it can run slowly or crash." \
        "Copy the hyperv features from a Red Hat Windows template to spec.template.spec.domain.features. $restart" ;;
    5:"no hyperv feature block"*)
      _ft "Hyper-V settings are missing" "Windows needs these settings for stable timing. Without them it can run slowly or crash." \
        "Copy the hyperv features from a Red Hat Windows template to spec.template.spec.domain.features. $restart" ;;

    6:"evictionStrategy=None"*)
      _ft "Draining a node will shut down the VM" "evictionStrategy is None, so the VM is not live-migrated. Windows gets time to shut down (terminationGracePeriodSeconds), and is stopped by force only if it is still running after that." \
        "Set evictionStrategy to LiveMigrate or LiveMigrateIfPossible." ;;
    6:"VM unset and cluster default is None"*)
      _ft "Draining a node will shut down the VM" "The VM has no evictionStrategy and the cluster default is None, so it is not live-migrated. Windows gets time to shut down (terminationGracePeriodSeconds), and is stopped by force only if it is still running after that." \
        "Set evictionStrategy to LiveMigrate on the VM, or for the cluster in the HyperConverged resource." ;;
    6:"VM unset and cluster default"*)
      _ft "Cluster evictionStrategy has an unexpected value" "The VM has no evictionStrategy, and the cluster default is ${msg#*cluster default is }." \
        "Set evictionStrategy to LiveMigrate on the VM or on the cluster." ;;
    6:*"unable to determine cluster default"*)
      _ft "Cluster evictionStrategy could not be read" "The VM has no usable evictionStrategy of its own, so the cluster default decides what happens when a node is drained." \
        "Set evictionStrategy to LiveMigrate on the VM, or confirm the cluster default." ;;
    6:*"LiveMigratable=True, but "*)
      val="${msg#*LiveMigratable=True, but }"; val="${val%% -- *}"
      _ft "VM cannot live-migrate, so it blocks node drains" "The VM reports that it can live-migrate, but ${val}. Node drains and OpenShift upgrades wait until someone shuts it down." \
        "Set a CPU model that all your nodes support, then restart the VM. Or set evictionStrategy to LiveMigrateIfPossible so a drain shuts it down cleanly." ;;
    6:*"LiveMigratable=False"*)
      [[ "$msg" =~ \(reason:\ ([^\)]*)\) ]] && val=", reason: ${BASH_REMATCH[1]}"
      _ft "VM cannot live-migrate, so it blocks node drains" "evictionStrategy is LiveMigrate, but the VM reports LiveMigratable=False${val}. Node drains and OpenShift upgrades wait until someone shuts it down. Forcing the drain can stop Windows without a clean shutdown." \
        "Fix the reason above, shut the VM down before maintenance, or set evictionStrategy to LiveMigrateIfPossible so a drain shuts it down cleanly."
      [[ "$val" == *NoTSCFrequency* ]] && FT_FIX="$FT_FIX For the missing TSC frequency, see Gate 12." ;;
    6:*"exposes no LiveMigratable condition"*)
      _ft "Live migration status is not known" "The running VM does not report whether it can live-migrate." \
        "Run 'oc get vmi <vm> -o yaml' and check the LiveMigratable condition." ;;

    7:"migrated guest"*)
      _ft "Migrated VM uses nested virtualization or WSL" "WSL, Hyper-V or memory integrity (VBS) inside Windows, together with leftover VMware drivers or Sapphire Rapids CPUs, can crash Windows (HYPERVISOR_ERROR)." \
        "Remove any leftover VMware VMMemCtl driver (KCS-7132519). On Sapphire Rapids nodes, install current Windows updates or use a lower CPU model (KCS-7129650). Turning on nested virtualization on the host is not a supported fix." ;;
    7:"Windows uses nested virtualization"*"Sapphire Rapids"*)
      val="${msg#*virtualization (}"
      _ft "Windows may not boot on Sapphire Rapids nodes" "Windows uses WSL, Hyper-V or memory integrity (VBS), shown by: ${val%%)*}. With this CPU model, that can stop it from booting on Sapphire Rapids nodes." \
        "Install a Windows update released after January 2025 (KB5049983 on Server 2022), or set a lower CPU model (KCS-7129650). Then collect the guest files again: they show whether the update is there. Turning on nested virtualization on the host is not a supported fix." ;;
    7:"not known if Windows uses"*)
      _ft "Use of WSL, Hyper-V or VBS is not known" "The cluster has Sapphire Rapids nodes. Windows may fail to boot there if it uses one of them. It can only be read from inside the guest." "$collect" ;;
    7:"signs of WSL"*)
      _ft "VM may use nested virtualization or WSL" "The VM's annotations or Windows features suggest it. On Sapphire Rapids nodes, or with leftover VMware drivers, this can crash Windows (HYPERVISOR_ERROR)." \
        "Collect the guest files to confirm it. On Sapphire Rapids nodes, install current Windows updates or use a lower CPU model (KCS-7129650). If the VM came from VMware, remove its leftover drivers. Turning on nested virtualization on the host is not a supported fix." ;;
    8:"node "*" < "*)
      _ft "AMD microcode is too old" "${msg%% -- *}." \
        "Ask your hardware vendor for a firmware or BIOS update with this microcode version. Red Hat updates do not fix this." ;;
    8:"node "*"probe skipped"*)
      val="${msg#node }"
      _ft "AMD microcode was not checked" "Node ${val%%:*} has an affected AMD CPU. BSOD_SKIP_MICROCODE_PROBE=1 turned this check off." \
        "Check that the microcode is ${AMD_MICROCODE_FIX:-current} or later, or run this audit once as cluster administrator without that setting." ;;
    8:"node "*)
      val="${msg#node }"
      _ft "AMD microcode could not be read" "Node ${val%%:*} has an affected AMD CPU, but its microcode version could not be read. Reading it needs 'oc debug node', which only cluster administrators can use." \
        "Check that the microcode is ${AMD_MICROCODE_FIX:-current} or later. If not, ask your hardware vendor for a firmware or BIOS update." ;;
    8:*"cpu-family label missing"*)
      _ft "AMD CPU family is not known" "The node labels do not show the CPU family, so an affected CPU cannot be ruled out." \
        "Check that the microcode on the AMD nodes is ${AMD_MICROCODE_FIX:-current} or later." ;;
    9:"AMD cluster + arch-capabilities"*)
      _ft "arch-capabilities is not turned off on AMD nodes" "On AMD nodes, Windows Server 2025 and Windows 11 can crash at boot after the June 2025 updates (UNSUPPORTED_PROCESSOR)." \
        "Install Microsoft update KB5060829 or a later cumulative update. If you cannot, add {name: arch-capabilities, policy: disable} to spec.template.spec.domain.cpu.features for now, because it can slow the VM down (KCS-7125237). $restart" ;;
    9:"arch-capabilities risk cannot be assessed"*)
      _ft "arch-capabilities could not be checked" "The node list could not be read, so it is not known whether the cluster has AMD nodes." \
        "Get read access to nodes, then run this audit again." ;;
    10:"virtio-blk multiqueue is on "*" and guest virtio-win "*)
      val="${msg##*guest virtio-win }"
      _ft "Disk driver lacks the multiqueue fix" "The guest has virtio-win ${val%% *}. On very fast storage, versions before $multiqueue_fix can crash Windows and corrupt data on VMs with more than one CPU (KCS-7136486)." \
        "$driver_fix Setting blockMultiQueue to false does not help." ;;
    10:"virtio-blk multiqueue is on "*"not known"*)
      _ft "Disk driver may lack the multiqueue fix" "The driver version is not known. On very fast storage, versions before $multiqueue_fix can crash Windows and corrupt data on VMs with more than one CPU (KCS-7136486)." \
        "Collect the guest files (see NEXT STEPS), then run this audit again." ;;
    10:"virtio-"*" multiqueue is on "*"community drivers"*)
      val=""; [[ "$msg" == virtio-scsi* ]] && val=" (virtio-scsi)"
      _ft "Disk driver may lack the multiqueue fix$val" "$community On very fast storage, a driver without the fix can crash Windows and corrupt data on VMs with more than one CPU (KCS-7136486)." \
        "$driver_fix" ;;
    10:"virtio-"*" multiqueue is on "*"no virtio-win package version"*)
      val=""; [[ "$msg" == virtio-scsi* ]] && val=" (virtio-scsi)"
      _ft "Disk driver may lack the multiqueue fix$val" "$no_package On very fast storage, versions before $multiqueue_fix can crash Windows and corrupt data on VMs with more than one CPU (KCS-7136486)." \
        "$driver_fix" ;;
    10:"guest virtio-win "*"until Windows restarts"*)
      _ft "New disk driver starts only after a restart" "The new driver has the multiqueue fix, but the old one still runs. If the old one is older than $multiqueue_fix, it can crash Windows and corrupt data on very fast storage (KCS-7136486)." \
        "$restart_guest" ;;
    10:"virtio-scsi multiqueue is on "*" and guest virtio-win "*)
      val="${msg##*guest virtio-win }"
      _ft "Disk driver lacks the multiqueue fix (virtio-scsi)" "The guest has virtio-win ${val%% *}. The crash is confirmed for virtio-blk and rarer on virtio-scsi, so this is a precaution (KCS-7136486)." \
        "$driver_fix" ;;
    10:"virtio-scsi multiqueue is on "*"not known"*)
      _ft "Disk driver may lack the multiqueue fix (virtio-scsi)" "The driver version is not known. The crash is confirmed for virtio-blk and rarer on virtio-scsi, so this is a precaution (KCS-7136486)." \
        "Collect the guest files (see NEXT STEPS), then run this audit again." ;;

    11:"storage latency NOT measured"*)
      _ft "Storage latency was not measured" "" \
        "Check that you can read cluster monitoring data, or measure disk latency inside the guest."
      val="${msg#*NOT measured (}"; FT_WHY="The query gave no data: ${val%%) -- *}." ;;
    11:"storage latency "*)
      val="${msg#storage latency }"; val="${val%% *}"
      _ft "Storage latency is high" "Average latency over the last hour was $val. This is an early warning: single requests can take much longer, and Windows can crash when one takes more than 60 seconds." \
        "Check the storage behind the VM's disks. Raising IoTimeoutValue in the guest only buys time (KCS-7132512)."
      if [[ "$msg" == *severe-degradation* ]]; then
        FT_TITLE="Storage latency is severe"
        FT_WHY="Average latency over the last hour was $val. At this level, single requests can take more than 60 seconds, which can crash Windows."
      fi ;;
    12:"TSC frequency mismatch"*)
      _ft "Nodes have different TSC frequencies" "${msg%% -- *}. Live migration between them can crash Windows (CLOCK_WATCHDOG_TIMEOUT)." \
        "Limit the VMs to nodes with the same TSC frequency, for example with a nodeSelector. The same CPU type is not enough. See the node label cpu-timer.node.kubevirt.io/tsc-frequency." ;;
    12:"no tsc-frequency"*)
      _ft "Nodes do not report their TSC frequency" "Windows VMs that use Hyper-V reenlightenment cannot live-migrate without it. Gate 6 lists the affected VMs. This is common when the nodes are VMs themselves." \
        "On physical nodes, check that the BIOS and CPU offer an invariant TSC. Otherwise set evictionStrategy to LiveMigrateIfPossible." ;;
    13:"QGA not reporting"*)
      _ft "Guest agent is not reporting" "Without the guest agent, snapshots of running VMs may not be consistent, OpenShift does not see details of the guest OS, and guest files cannot be collected automatically." \
        "Run virtio-win-guest-tools from the virtio-win ISO, and check that the QEMU Guest Agent service is running in Windows." ;;
    14:*"exceeds the Windows Desktop limit"*)
      _ft "Too many CPU sockets for Windows 10 or 11" "The VM has ${msg%% exceeds*}, but these versions use at most 2. Windows ignores the others, so the VM is slower than expected. This does not cause a crash." \
        "Set at most 2 sockets, and add CPUs as cores. $cores" ;;
    14:"sockets="*)
      _ft "CPU sockets may exceed the Windows limit" "The VM has ${msg%% and the*}, and its Windows edition is not known. Windows 10 and 11 use at most 2." \
        "If this is Windows 10 or 11, set at most 2 sockets, and add CPUs as cores. $cores" ;;
    14:"the CPU and memory limits of"*)
      _ft "Largest CPU and memory size not known" "The CPU or memory settings of the VM could not be read as numbers." \
        "Check cpu and memory in spec.template.spec.domain of the VM, then run this audit again." ;;
    14:"the memory size of "*)
      _ft "Memory size is not known" "MTV did not report the memory size of this Windows 11 VM." \
        "If the VM has 256 GiB memory or more and will run on AMD, set memory.maxGuest to the same value as memory.guest, and cpu.maxSockets to 2, in spec.template.spec.domain (KCS-7150086)." ;;
    14:"the VM can grow to "*)
      val="${msg#the VM can grow to }"; val="${val%% *}"
      _ft "VM may not boot: more than 255 possible vCPUs" "With CPU hotplug, this VM can grow to $val vCPUs. By default, OpenShift reserves 4 times the CPUs that you set. Above 255, Windows may not find its boot disk (INACCESSIBLE_BOOT_DEVICE)." \
        "Set maxSockets in spec.template.spec.domain.cpu so that maxSockets x cores x threads is less than 255. The current socket count turns CPU hotplug off. If the VM already has 255 or more vCPUs, it needs fewer (KCS-7150614). $restart" ;;
    14:"Windows 11 on AMD can grow to "*)
      val="${msg#Windows 11 on AMD can grow to }"; val="${val%% memory*}"
      _ft "Windows 11 may not boot: too much possible memory" "With memory hotplug, this VM can grow to $val. By default, OpenShift reserves 4 times the memory that you set. From about 1 TiB, Windows 11 on AMD stops during boot or installation." \
        "In spec.template.spec.domain, set memory.maxGuest to the same value as memory.guest, and cpu.maxSockets to 2 (KCS-7150086). $restart If the installation failed before, install Windows again." ;;

    15:"guest virtio-win version not available"*)
      _ft "Driver version is not known" "It can only be read from inside the guest." "$collect" ;;
    15:*"looks like a Windows binary"*)
      _ft "Driver version is not recorded in Windows" "$no_package" "$driver_fix" ;;
    15:"guest virtio-win "*"is a community build"*)
      _ft "Drivers are not from Red Hat" "$community" "$driver_fix" ;;
    15:*"not a parseable package version"*)
      _ft "Driver version could not be read" "The collected file does not contain a usable virtio-win package version." "$collect" ;;
    15:*"verdict for "*"could not be interpreted"*)
      _ft "Driver version could not be graded" "The version was collected, but the check gave no clear answer." "$collect" ;;
    15:*"collection tooling requires, and older virtio-win images"*)
      _ft "Driver is too old for full data collection" "The guest has ${msg%% is below*}, which is as old as the early virtio-win images of this OCP version." \
        "$driver_fix" ;;
    15:*"collection tooling requires"*)
      _ft "Driver is too old for data collection" "The guest has ${msg%% is below*}, so collected files may be incomplete." \
        "$driver_fix" ;;
    15:"guest virtio-win "*" FAIL "*|15:"guest virtio-win "*" WARN "*)
      val="${msg#guest virtio-win }"
      _ft "Driver is out of date" "The guest has virtio-win ${val%% -- *}, which has known problems." \
        "$driver_fix" ;;
    15:"virtio driver update to "*)
      val="${msg#virtio driver update to }"
      _ft "Driver update needs a restart" "virtio-win ${val%% is not finished*} is installed, but Windows still runs the old version of one or more drivers." \
        "$restart_guest" ;;
    15:"Windows did not report whether a virtio driver"*)
      _ft "Pending driver restart was not checked" "If a driver update still needs a restart, the old driver is the one that runs." "$collect" ;;
    15:"guest OS "*"is not a Red Hat Certified"*)
      _ft "Windows version is not certified" "${msg%% is not a Red Hat*} is not certified for OpenShift Virtualization, and current drivers do not support it." \
        "Plan a move to a certified Windows version (https://access.redhat.com/articles/4234591). A driver update does not fix this." ;;
    15:"KB4474419 confirmed ABSENT"*)
      _ft "Windows update KB4474419 is missing" "Without it, Windows Server 2008 cannot load the virtio drivers and will not boot after migration." \
        "On the source VM, before migrating, install KB4474419, then add the virtio drivers from the 1.9.12 ISO and prepare the first boot as in KCS-7149435. If the download page does not list 1.9.12, ask Red Hat Support for it." ;;
    15:*"KB4474419 probe"*)
      _ft "Windows update KB4474419 was not checked" "Windows Server 2008 needs it to load the virtio drivers." \
        "Run scripts/collect-win2k8-kb-probe.cmd in the guest, then run this audit again." ;;
    16:"phantom NIC status unknown"*)
      _ft "Leftover VMware devices were not checked" "They can only be listed from inside the guest." "$collect" ;;
    16:*"phantom NIC configuration(s)"*)
      _ft "Leftover network cards in Windows" "Found ${msg%% with stale*} with old IP settings. They can conflict with the new network card." \
        "In Device Manager, turn on View > Show hidden devices, then remove the old network cards." ;;
    16:"running VMware drivers were not checked"*)
      _ft "Running VMware drivers were not checked" "The collected files do not say which VMware drivers run in Windows." "$collect" ;;
    16:"VMware driver still running: "*)
      val="${msg#VMware driver still running: }"; val="${val%% -- *}"
      if [[ "${val,,}" == *vmmemctl* ]]; then
        val="Windows still runs $val. The VMMemCtl driver may crash Windows (HYPERVISOR_ERROR) after a migration."
      else
        val="Windows still runs $val. The known crash involves another VMware driver (VMMemCtl), so this is a precaution."
      fi
      _ft "A VMware driver still runs in Windows" "$val" \
        "Uninstall VMware Tools, then restart Windows (KCS-7132519). If the uninstaller does not work outside VMware, remove the drivers by hand." ;;
    16:*"unused VMware device"*)
      _ft "Unused VMware devices in Windows" "Windows still lists ${msg%% unused*} device(s) from VMware that no longer exist. They are not known to crash Windows." \
        "In Device Manager, turn on View > Show hidden devices, then remove the VMware devices." ;;

    17:*"missing one or more REQUIRED"*)
      _ft "Windows templates lack required Hyper-V settings" "Affects ${msg%% missing one*}. VMs made from them can crash." \
        "Add the missing hyperv features. The full message lists them. Built-in templates are managed by the cluster, which undoes your changes, so change a copy. Existing VMs do not change." ;;
    17:*"non-virtio boot disk"*)
      _ft "Windows templates do not use virtio for the boot disk" "Affects ${msg%% with non-virtio*}." \
        "Set the boot disk bus to virtio. Built-in templates are managed by the cluster, which undoes your changes, so change a copy. Existing VMs do not change. Do not switch them without installing the driver first." ;;
    18:*"can give a VM more than 255 vCPUs"*)
      val="${msg#*hotplug: }"; val="${val%% -- *}"
      _ft "Instance types too large for Windows" "With CPU hotplug, a VM that uses one of these can grow to more than 255 vCPUs: $val. Windows may then not find its boot disk (INACCESSIBLE_BOOT_DEVICE)." \
        "Use a smaller instance type for Windows VMs. Or set maxSockets in a copy of the instance type, so that maxSockets x cores x threads is less than 255; the preference of the VM decides how many of the CPUs are sockets (KCS-7150614)." ;;
    19:"arch-capabilities compliance"*)
      _ft "Windows preferences could not be checked for arch-capabilities" "The node list could not be read." \
        "Get read access to nodes, then run this audit again." ;;
    19:*"REQUIRED preferredHyperv"*)
      _ft "Windows preferences lack required Hyper-V settings" "Affects ${msg%% missing one*}: ${msg##*Preferences: }. VMs that use them can crash." \
        "Add the missing preferredHyperv features. The full message lists them. Built-in preferences are managed by the cluster, which undoes your changes, so change a copy. Existing VMs do not change." ;;
    19:*"without preferredDiskBus"*)
      _ft "Windows preferences do not use virtio disks" "Affects ${msg%% without*}. New VMs that use them get slower emulated disks." \
        "For new VMs, use the preferences that end in .virtio, for example windows.2k22.virtio. In your own preferences, set preferredDiskBus to virtio. Do not switch existing VMs without installing the driver first." ;;
    19:*"missing arch-capabilities"*)
      _ft "Windows preferences do not turn off arch-capabilities" "Affects ${msg%% missing arch*}. On AMD nodes, Windows Server 2025 and Windows 11 can crash at boot." \
        "Install Microsoft update KB5060829 or a later cumulative update in the guests (KCS-7125237). Or add {name: arch-capabilities, policy: disable} to spec.cpu.preferredCPUFeatures. Built-in preferences are managed by the cluster, which undoes your changes, so change a copy. Existing VMs do not change." ;;
    20:"could not list VirtualMachines"*)
      _ft "Alert coverage could not be checked" "The list of VMs could not be read." "Check your read permissions, then run this audit again." ;;
    20:*"INVISIBLE to annotation-dependent alerts"*)
      _ft "Some alerts cannot fire for these VMs" "The memory and eviction alerts cannot tell that it runs Windows: spec.template.metadata.annotations has no vm.kubevirt.io/os annotation, and no guest agent reports. This is a monitoring gap, not a crash risk." \
        "Get the guest agent running, or add the annotation. Run this audit with --suggest-annotate to get the commands. $restart"
      [[ "$msg" =~ ^([0-9]+/[0-9]+)\ Windows ]] && FT_WHY="Affects ${BASH_REMATCH[1]} Windows VMs. $FT_WHY" ;;
    20:"OCP version could not be determined"*)
      _ft "Node alerts could not be checked" "The OCP version is not known, so it is unclear whether the AMD and mixed-CPU alerts can fire." \
        "Get read access to clusterversion, then run this audit again." ;;
    20:"OCP "*"predates"*)
      _ft "AMD and mixed-CPU alerts cannot fire" "This OCP version does not export node labels to monitoring by default." \
        "Upgrade to OpenShift 4.14 or later, which exports them." ;;
    21:"virtio-win source image matches a KNOWN-BAD"*)
      val="${msg##*containerDisk to }"
      _ft "Attached virtio-win image is broken" "Windows Server 2025 cannot install its drivers from this image (KCS-7118237)." \
        "Change the windows-driver-disk image to ${val%.}."
      [[ "$msg" == *"could not be positively identified"* ]] && FT_WHY="This image is confirmed broken for Windows Server 2025 (KCS-7118237). The guest OS of this VM is not known, so it may be affected." ;;
    21:"boot disk bus "*"currently running"*)
      _ft "Installed disk driver is not confirmed" "Windows is running, so it has a working disk driver now. But no guest files were collected and no virtio-win disk is attached, so nothing shows which driver it has." \
        "Collect the guest files to confirm the installed driver. Attach the virtio-win disk (KCS-7141291) before you rebuild the VM or install Windows again." ;;
    21:"boot disk bus "*)
      _ft "Windows may have no driver for its boot disk" "No virtio-win disk is attached, and nothing confirms that the driver is installed. Without it, Windows cannot boot." \
        "Attach the virtio-win disk (KCS-7141291), or collect the guest files if the driver is already installed." ;;
    22:"guest virtio-win "*"older virtio-win image"*)
      val="${msg#guest virtio-win }"
      _ft "Driver lacks later crash fixes" "The guest has virtio-win ${val%% *}. It is as old as the virtio-win images that this OCP version shipped earlier, and updating the cluster does not change the driver inside Windows." \
        "$driver_fix" ;;
    23:"migrated VM"*)
      _ft "Migrated VM has not been confirmed to boot from virtio" "The boot disk is already on virtio, but nothing shows that Windows has started this way. The migration normally installs the driver, but the VM may still not boot." \
        "Start the VM and check that Windows boots and the guest agent reports. If it does not boot, switch the boot disk to SATA, start Windows, then move to virtio as in KCS-7025407. Attaching more driver disks does not help." ;;
    24:"VM is running but its scheduled node"*)
      _ft "Host kernel fix could not be checked" "No CPU or kernel data was collected for the VM's node." \
        "Get read access to nodes, then run this audit again." ;;
    24:*"no published KCS-7147022 fix floor"*)
      _ft "Host kernel fix could not be confirmed" "The VM runs on an AMD node with tlbflush on, and no fixed kernel version is known for it." \
        "Check KCS-7147022 for the fixed version for your OpenShift release." ;;
    24:"AMD host "*"BELOW"*)
      val="${msg#AMD host }"
      _ft "AMD node lacks a kernel fix" "Node ${val%% is BELOW*} runs a kernel with a known bug: when the Hyper-V setting tlbflush is on, as it is for this VM, Windows can crash at random (KCS-7147022)." \
        "Update OpenShift. Only if the VM is crashing now, set spec.template.spec.domain.features.hyperv.tlbflush.enabled to false, because it slows the VM down. $restart" ;;
    25:*"SATA bus"*)
      [[ "$msg" =~ SATA\ bus\ \(([^\)]*)\) ]] && val=" (${BASH_REMATCH[1]})"
      _ft "Disks use the slower SATA bus" "SATA is emulated${val:+; affected disks:$val}. Under heavy load, the added delay can crash Windows." \
        "Install the virtio driver, then move the disks to virtio (KCS-7025407). Do not switch the bus without the driver." ;;
    26:"VM has no recorded scheduled node"*)
      _ft "Storage stalls could not be checked" "The VM has no node yet." "Run this audit again once the VM is running." ;;
    26:"storage fabric stall NOT measured"*)
      _ft "Storage stalls could not be checked" "The node's disk data could not be read from cluster monitoring." \
        "Check that you can read cluster monitoring data, then run this audit again." ;;
    26:"node "*)
      val="${msg%% stayed at*}"; val="${val#node }"
      _ft "Storage may be stalled" "Node ${val%%:*}, ${val#*: }: at least 95% busy with almost no change, which can mean that the storage does not answer. These limits are an estimate, not from a KCS article." \
        "Check the storage network and storage system, not the guest. Crashes at that time are probably a result of it (KCS-7140879)." ;;
    27:"panic device model"*)
      _ft "Panic device stops the VM on a crash" "Windows cannot finish its crash dump, so the cause of a crash is hard to find." \
        "Remove panicDevices from spec.template.spec.domain.devices. $restart" ;;
    27:*"costs the crash dump"*)
      _ft "Panic device prevents crash dumps" "This KubeVirt version ends the VM as soon as Windows crashes. OpenShift gets the stop code, but Windows writes no crash dump. This was measured on OCP 4.22; the KCS article does not mention it." \
        "Remove panicDevices from spec.template.spec.domain.devices, or preferredPanicDeviceModel from the preference. $restart" ;;
    27:*"KubeVirt version could not be read"*)
      _ft "Panic device could not be checked" "The KubeVirt version is not known, so it is unclear whether Windows can write a crash dump." \
        "Get read access to the KubeVirt resource in openshift-cnv, then run this audit again." ;;
    28:"Ceph RBD without"*)
      val="${msg#*(storage class }"
      _ft "Ceph disk without the setting for Windows" "Storage class ${val%%)*} does not set krbd:rxbounce. Windows can then cause checksum errors, so data is sent again and the storage gets slower. This is general knowledge: no KCS article links it directly to a crash." \
        "Move the disk to ${msg##*Fix: move the disk to }. Changing the old storage class does not change existing disks. Steps: docs/storage.md, 'Ceph disks for Windows'." ;;
    28:"the list of persistent volumes"*)
      _ft "Ceph disks were not checked" "The list of persistent volumes could not be read." \
        "Get read access to persistentvolumes and storageclasses, then run this audit again." ;;
  esac
  [ "$possible" -eq 1 ] && FT_TITLE="If this VM runs Windows: $FT_TITLE"
  return 0
}

# source_text <vmware|openshift> <gate> <message> <reason>
# Adjusts FT_* for a VM that has not been migrated yet: some fixes only work on a
# VM that already runs on this cluster.
source_text() {
  case "$1:$2:$3" in
    vmware:0:"no OS label"*|vmware:0:"if this VM runs Windows: no OS label"*)
      _ft "Guest OS is not known" "VMware does not say which OS this VM runs. It was checked as possibly Windows." \
        "In vSphere, set the guest OS type of the VM. VMware Tools in the guest also report it." ;;
    vmware:9:*"arch-capabilities NOT disabled"*)
      FT_FIX="Install Microsoft update KB5060829 or a later cumulative update in the source VM. This check cannot see updates, so it still reports the VM afterwards. To migrate it then, set 'strict: false' in the hook, or run the plan check without --strict." ;;
    vmware:14:"the VM can grow to "*|vmware:14:"if this VM runs Windows: the VM can grow to "*)
      FT_FIX="In vSphere, give the VM fewer than 64 vCPUs before the migration. Or keep the size: MTV cannot set maxSockets, so set 'strict: false' in the hook, or run the plan check without --strict. After the migration, set maxSockets in spec.template.spec.domain.cpu so that maxSockets x cores x threads is less than 255, then run 'virtctl restart <vm>' (KCS-7150614)." ;;
    vmware:14:"Windows 11 on AMD can grow to "*)
      FT_FIX="MTV cannot set this. After the migration, set memory.maxGuest to the same value as memory.guest, and cpu.maxSockets to 2, in spec.template.spec.domain. Then run 'virtctl restart <vm>' (KCS-7150086)." ;;
    vmware:14:*"sockets="*)
      FT_FIX="In vSphere, set the cores per socket so that the VM has at most 2 sockets. You can also change it after the migration." ;;
    vmware:25:*)
      FT_FIX="Install the virtio-win drivers in the source VM, then set useCompatibilityMode to false in the Plan. Or move the disks to virtio after the migration (KCS-7025407)." ;;
    openshift:*)
      [ "$4" = "guest-evidence" ] && \
        FT_FIX="Run cnv-qga-fleet-collect.sh on the source cluster. Then run the plan check with BSOD_GUEST_EVIDENCE_DIR set to its output folder. The MTV hook cannot read these files." ;;
  esac
  return 0
}
