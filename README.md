# Activity Scanner — Public Releases

This repository is the public update channel for Activity Scanner. It stores release packages and release notes; the development repository remains separate.

**Important:** the Python release asset is a downloadable `.py` file and is therefore publicly readable. The update channel is public so installations can check and download updates without a GitHub token.

## Update endpoint

`https://api.github.com/repos/Xlst888/ActivityScanner-Releases/releases/latest`

No GitHub Personal Access Token is required for public release checks or downloads.

## Required release assets

Attach assets with these exact names:

| Application mode | Asset name |
| --- | --- |
| Python | `activity_scanner.py` |
| Windows executable | `ActivityScanner.exe` |

A release intended only for Python users needs only `activity_scanner.py`. Add `ActivityScanner.exe` when publishing a compatible Windows executable build.

## Publishing

1. Open **Releases → Draft a new release**.
2. Create a version tag matching the application, for example `v0.296.1`.
3. Upload the required asset(s) using the exact names above.
4. Add release notes and publish.

Do not publish until the required files have finished uploading.

## Current status

- History-tested baseline: `0.296.0`.
- Public-updater integration build: `0.296.1`.
- First GitHub Release: not yet published.

Never commit API keys, access tokens, user data, local databases, or settings.