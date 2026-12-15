# Roadmap

These ideas build on Hylianscan's existing probe registry, passive-provider flow, and structured reports.
Completed items are removed instead of kept as history; use the git log for past work.

- [ ] Add reusable TXT report templates while keeping JSON as the stable machine-readable format.
- [ ] Expand protocol fingerprinting through focused probes that preserve raw evidence and report uncertainty.
- [ ] Publish to PyPI after release validation and the `pipx` install path are stable.
- [ ] Wire the module-only helpers into the CLI once their contracts are reviewed:
  `modules/internetdb.py` (keyless Shodan InternetDB enrichment), `modules/diff_engine.py`
  (report-to-report diff), `modules/katana_runner.py` (ProjectDiscovery Katana crawl), and
  `modules/probes/ntlm.py` (NTLMSSP Type-2 challenge decoding). Each needs option validation,
  help/README updates, and regression coverage before it is announced as a scan feature.
