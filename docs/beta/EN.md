# Harmony Sync 0.0.1 · private Huawei test

**Use disposable copies only.** Assume the test may lose them. Use a trusted local network, a separate Syncthing 1.27.2 or 2.1.2 instance and an empty destination. Keep personal photos, real backups and credentials out of the test.

Behavior on physical ARM64 hardware, the system folder picker, persistent permissions including DEC, and protection equivalent to S2 are all unverified. The private key lives in the app sandbox. Hardware-backed protection has not been demonstrated.

## Install and start

1. This private beta enables manual sending. For a local development team test, use only an installation verified by the administrator for this phone and continue at step 3. External testers should wait for a private invitation. Check that the invited account and phone are eligible. The target is ARM64, API 23. Availability depends on your region and phone support.
2. Sign in with the invited account in the official client specified in the invitation (AppTest or AppGallery). Join the test, verify Harmony Sync 0.0.1 and install only the offered test version. Keep your invitation private. No USB debugging or UDID sharing is needed for invitation testing.
3. If the test is missing, an existing installation uses another signature or the system refuses installation, stop and contact the owner. Avoid unsigned and lab packages. Keep existing data and security controls intact.
4. Open Harmony Sync. English is the default. Check the version and restart status in **Settings**. If prompted to restart, fully stop and reopen the app. Stop testing if the message persists.

## Make one manual backup

1. Create a fresh folder on the phone with two different files, for example both files from the supplied `input` folder (keep `SHA256SUMS` on the computer). Keep independent originals on the computer and calculate both SHA‑256 hashes first. Allow space for working copies on the phone.
2. Under **Backup → Set up computer**, use **Create device ID** if needed. Add the phone ID to the test Syncthing instance. There, create an empty Receive Only folder with a folder ID such as `hs-beta` and share it only with this phone. The folder must have exactly two devices including the computer.
3. Tap **Add computer**. On trusted Wi-Fi try **Fill details** or paste the ID. Discovery does not establish trust. Check the full ID, address and port directly on the computer. Stop on mismatch. If discovery is empty, manually enter the computer's full device ID checked directly in Syncthing, its address without http://, the actual TCP sync port (different from the web interface), the same folder ID and a nickname. Tap **Pair and verify**. If the certificate does not match, stop. Never reset the identity or trust a replacement certificate to work around an error.
4. After pairing tap **Done, back to Backup**. In **Backup**, tap **Choose folder** and grant access only to the test folder. Stop if selection or permission verification fails. If sending is disabled, report that message and skip the transfer steps.
5. Once the folder is verified, tap **Back up now**. Keep the screen on and the app in the foreground. The session may wait about two minutes after the last block. Offering files does not establish delivery. Once Syncthing finishes, compare file count, sizes and both SHA‑256 hashes with your originals. Stop immediately on any mismatch.

Only regular files directly inside one folder are supported, from phone to computer. A subfolder rejects the entire batch. Exclude encrypted folders, scheduling, background operation, reverse sync and restoration from the computer. Plan at most five starts for this test. The 16-generation cap includes discarded attempts that created a generation. At `GENERATION_HISTORY_FULL`, stop retrying and keep app data intact.

## Phone checklist

| Action | Check |
|---|---|
| Visit both tabs. Try English, Czech and Simplified Chinese in Settings. Return to computer setup and check discovery resumes. | Readable labels, correct icon and version, no crash. |
| Cancel the picker first, then select the test folder. Close the app and reboot the phone. | Cancellation leaves the selection unchanged. Verify actual read access by backing up after reboot without selecting again. |
| Change a test file, record its new hash and tap **Cancel backup** during a transfer. | Record the result. Blocks already sent may arrive. The source must remain unchanged. Restart if required, start another backup manually and compare the new hashes. |
| Stop the test Syncthing instance and try a backup. | No false delivery confirmation. Reopen the app and check the last status. |
| If the phone allows it, revoke folder access in system settings. | A new backup must not read files without permission. Report “unavailable” if there is no control. |
| Check notifications before the first unlock after reboot. | Report exposure without sharing content. This observation and a successful backup cannot establish S2 equivalence. That requires technical inspection on the device. |

## Report and finish

Use the agreed private channel. Send only app version, phone model without serial number, OS and Syncthing versions, language, step number, expected and actual state, stable code, and “match/mismatch”. Omit logs, screenshots, files, hashes, paths, addresses, device names, IDs, keys, certificates and raw system errors.

Cancel any active operation and wait for it to finish. In **Backup** confirm **Stop backing up this folder** and, if available, **Forget earlier folders**. In **Backup → Manage computer** remove the computer. Stop sharing in Syncthing and remove the test phone. Check system permissions and uninstall Harmony Sync through system settings only when finished. If locked out, stop sharing on the computer first and report the issue. Uninstalling may destroy local identity and history. Check and remove external copies separately when no longer needed.
