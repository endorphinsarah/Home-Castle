# Contributing to Home Castle

Thanks for your interest. Home Castle is an early proof of concept.

- **Defensive scope only.** Contributions must stay defensive and home-network focused. Anything that changes settings on a device must stay behind an explicit user Approve step, and scans must stay limited to the user's own private home network.
- **Run the tests** before proposing a change: `cd app && python -m pytest -q`.
- **Keep it friendly.** User-facing text should be plain English for non-technical home users.
- **No telemetry** and no network calls beyond the approved model download and the local servers on 127.0.0.1.
- Please open an issue to discuss larger changes first.
