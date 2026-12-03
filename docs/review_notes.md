# Upload-only revision

The dashboard no longer has a sample selector or auto-loaded dataset. Only uploaded SSH logs are analyzed. Test fixtures are isolated under tests/fixtures. Stale sample screenshots and reports were removed. Year and source UTC offset are configurable; detection settings are collapsible. Date selection is keyed to file content and timestamp settings. Detection rules remain unchanged.

Verification: Python compilation succeeded; parser and detection tests: 17 passed. Streamlit is unavailable in the review environment; the browser UI and Streamlit-dependent export tests have not been run. No real log was supplied for validation.
