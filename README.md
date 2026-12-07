# Activity Scanner — Public Releases

This repository is the public update channel for Activity Scanner.

## Update endpoint

The application checks the latest published release at:

`https://api.github.com/repos/Xlst888/ActivityScanner-Releases/releases/latest`

No GitHub Personal Access Token is required for public release checks or downloads.

## Required release assets

Attach assets with these exact names:

| Application mode | Asset name |
| --- | --- |
| Python | `activity_scanner.py` |
| Windows executable | `ActivityScanner.exe` |

## Publishing

1. Open **Releases → Draft a new release**.
2. Create a version tag, for example `v0.288.0`.
3. Upload the appropriate asset(s) using the exact names above.
4. Add release notes and publish.

Do not publish until the required files have finished uploading.

## Current status

- Updater-integrated Python build: `0.288.0`.
- First GitHub Release: not yet published.
- The private source repository remains separate from this public update channel.

Never commit API keys, access tokens, user data, local databases, or settings.
