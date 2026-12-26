# acm — conventions

- **ACM ConfigurationPolicy Go template escaping** — PrometheusRule annotations with `{{ $labels }}` syntax require both `hub-templates: "raw"` and `disable-templates: "true"` annotations on the ConfigurationPolicy metadata
- **PrometheusRules need `mustonlyhave`** with `metadataComplianceType: musthave`. With `musthave`, RHACM merges lists: a changed rule is added and the old one keeps firing (seen on 2.17)
- **Guest metrics belong in `metrics_list.yaml`**, not `uwl_metrics_list.yaml`: `openshift-cnv` is scraped by the platform Prometheus
- **Support all RHACM versions that Red Hat supports**, not only the newest. Live-tested: 2.17
