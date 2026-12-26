# stream-capped-el9-4

An old driver on a release whose first virtio-win images had no fixed driver.

- `clusterversion.txt` = `4.18.26` -> el9_4, whose first images had 1.9.46
- guest `virtio_version.txt` = `1.9.46` -> lacks the fixes

Expected: a normal Gate 15 warning that counts in the `driver` domain. Newer images exist
for this release since August 2026. Only OCP 4.12 still uses gate 22 (weight 0).
