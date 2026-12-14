# AIO Announcements

Independent content-only publisher for the AIO app. The public feed contains one signed plain-text announcement or a signed empty state. Workflows use the owner already designated in GitHub. The only hosted output is feed.json. There is no custom login, backend or analytics.

GitHub Actions > Preview Announcement > Run workflow. Select the operation, fill in the applicable fields, and read the preview in the run Summary. Then open Publish Announcement, paste the number shown in the summary, check the confirmation and run it. Look for Published and verified in the Publish run Summary. If verification fails, retry the same preview number. Only enter content intended for public release. Preview inputs, run summaries, artifacts and publication history may be public.

This repository must contain public publisher code and public verification keys only. Store the signing key as an environment secret. Keep the recovery private key offline. Never add AIO app source, app release credentials, user records, draft materials, passwords or private keys.
