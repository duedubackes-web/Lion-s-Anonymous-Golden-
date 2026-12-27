# AURION Local Self-Test

Run a safe smoke test on the Linux computer before a broader scan:

```sh
python3 aurion_self_test.py
python3 aurion_self_test.py --output "$HOME/aurion-self-test.json"
python3 -m unittest discover -s tests -p 'test_aurion_self_test.py' -v
```

The self-test creates one tiny synthetic ELF-header/PDF-extension file in a
temporary directory, verifies that the static file scanner flags the mismatch,
and takes a read-only endpoint inventory snapshot. It does not scan personal
folders, execute the sample, contact the network, stop processes, or modify
system settings. The temporary sample is automatically removed.

A passing result validates only these code paths; it does not certify that the
computer is clean or protected. Run a full scan separately against folders
you explicitly choose. Do not run with sudo for the initial test.
