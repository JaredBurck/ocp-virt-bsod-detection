# Administrator runbook

The runbook is now split into shorter pages. **Start with the [documentation overview](README.md).** This page
keeps the old section names, because alerts and bookmarks link to them.

## What this distribution contains

The audit scripts, the alerts and dashboards, and the optional parts for Tekton, RHACM and the Cluster
Observability Operator. It contains no Windows disk images. See the [overview](README.md).

## Prerequisites

[Installation: Prerequisites](install.md#prerequisites) and [Permissions](install.md#permissions).

## Installation

[Installation](install.md).

### Fleet evidence-completeness exporter

The alerts `BSODRisk_FleetEvidenceIncomplete` and `BSODRisk_ExporterCollectionFailing` link here.

- **What to do:** see
  [Alerts from the cluster](alert-response.md#alerts-from-the-cluster) and
  [how to find the affected VMs](alert-response.md#bsodrisk_fleetevidenceincomplete).
- **Install the exporter:** [Installation: Fleet exporter](install.md#fleet-exporter).
- **Settings and metrics:** [`exporter/README.md`](../exporter/README.md).

## Running the gate

[Running the audit](running-the-audit.md). The meaning of `[FAIL]`, `[WARN]` and `[UNKN]` is under
[Results](running-the-audit.md#results).

## Gate checks

[Gate reference](gate-reference.md), with all 26 gates.

## Gate behavior notes

[Gate reference](gate-reference.md). Each gate has its own section.

## Known limitations

[Versions and limitations](versions-and-limitations.md#known-limitations).

## virtio-win version matrix

[virtio-win drivers](virtio-win.md#which-version).

## Guest-side collector

[Guest collection](guest-collection.md).

### How the Collector Gets Into the Guest

[Guest collection: What it does in Windows](guest-collection.md#what-it-does-in-windows).

#### Manual collection

[Guest collection: Manual collection](guest-collection.md#manual-collection).

## Storage latency calibration

[Storage: Check the limits with your storage](storage.md#check-the-limits-with-your-storage).

## NFS Optimization (NetApp Trident, KCS-7144736 / KCS-7144746)

[Storage: NFS with NetApp Trident](storage.md#nfs-with-netapp-trident).

## Vendor routing (KCS-7129390)

[After a crash: Contact support](after-a-crash.md#3-contact-support).

## Opening a support case

[After a crash: Contact support](after-a-crash.md#3-contact-support).
