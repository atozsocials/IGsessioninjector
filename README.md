# IGTokenInjector

Rootless iOS 15+ Theos jailbreak tweak (Dopamine / palera1n) targeting Instagram (`com.burbn.instagram`) to inject a full Instagram session bundle into the active **Crane** container.

Because the tweak executes inside Instagram's process while Crane's container redirection is active, every cookie, Keychain entry, `NSUserDefaults` value, and `Authorization` override written by `IGTokenInjector` is isolated to whichever Crane container is currently active.

## Features

- **Cookies (`NSHTTPCookieStorage`)**: Supports both an array of cookie objects (with `name`, `value`, `domain`, `path`, `secure`, `httpOnly`, `expires`) and a simple key-value dictionary (defaulting to `.instagram.com`), replacing conflicting Instagram cookies cleanly and flushing storage to disk.
- **Authorization header override**: Optional `Bearer IGT:2:...` token stored per Crane container and injected into outgoing `instagram.com` / `*.instagram.com` requests via `NSMutableURLRequest` and `NSURLSession` hooks when no `Authorization` header is already set.
- **Keychain items**: Writes `kSecClassGenericPassword` entries (`service`, `account`, UTF-8 `value` or base64 `data`, optional `accessGroup` and `accessible`) via `SecItemDelete` + `SecItemAdd` inside the active Crane container's Keychain.
- **`NSUserDefaults`**: Sets or removes keys in the active Crane container's defaults.
- **Two injection triggers**:
  1. **Automatic on launch**: Checks `<Active Crane Container>/Documents/ig_session.json` first, then `/var/jb/var/mobile/Media/IGTokenInjector/ig_session.json`. Applies the bundle before Instagram initializes its app delegate and renames the file to `ig_session.applied.json` so it does not re-apply on subsequent launches.
  2. **In-app 3-finger double-tap menu**: Double-tap anywhere in Instagram with 3 fingers to paste and apply a JSON bundle from the clipboard, apply a pending `ig_session.json` file, inspect/export current Instagram cookies as JSON, or clear the saved `Authorization` override, with a prompt to restart Instagram.

---

## 1. Push to GitHub & Build the `.deb` via GitHub Actions

1. Create a new GitHub repository and push this folder as its root:

```bash
cd ig-token-tweak
git init
git add .
git commit -m "Initial IGTokenInjector rootless tweak"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

2. Open your repository on GitHub and click the **Actions** tab.
3. The **Build Rootless .deb** workflow runs automatically on every push to `main`/`master` (or manually via **Run workflow**).
4. Once the workflow succeeds, open the run and download the **`IGTokenInjector-rootless-deb`** artifact containing `com.igtokeninjector.tweak_1.0.0_iphoneos-arm64.deb`.

### Publishing a GitHub Release

Push a version tag matching `v*` to attach the compiled `.deb` and `SHA256SUMS.txt` directly to a GitHub Release:

```bash
git tag v1.0.0
git push origin v1.0.0
```

---

## 2. Install the `.deb` on Dopamine / palera1n (Rootless)

Transfer the `.deb` to your iPhone (AirDrop, iCloud Drive, SSH/SCP, or download directly from GitHub Actions/Releases in Safari), then install using any of the following:

- **Sileo / Zebra**: Share/open the `.deb` in Sileo or Zebra and tap **Get / Install**, then respring if prompted.
- **Filza**: Tap the `.deb` file, tap **Install**, wait for `dpkg` to finish, then respring.
- **SSH / Terminal**:

```bash
sudo dpkg -i com.igtokeninjector.tweak_1.0.0_iphoneos-arm64.deb
```

---

## 3. Inject a Session into a Crane Container

Prepare a session bundle based on `ig_session.example.json` (you can omit any optional section such as `authorization`, `keychain`, or `user_defaults`):

### Option A: In-App 3-Finger Double-Tap (Fastest)

1. Switch Instagram to the target **Crane** container and open Instagram.
2. Copy your `ig_session.json` contents to the iOS clipboard.
3. **Double-tap anywhere with 3 fingers** inside Instagram to open the **IGTokenInjector** sheet.
4. Tap **Paste & Apply Session JSON**, then tap **Restart Instagram**.
5. Reopen Instagram — the session is now loaded in that Crane container.

### Option B: Automatic Injection on Launch

1. Using **Filza** or SSH, place your `ig_session.json` in one of these locations:
   - **Per-container (recommended)**: `<Active Crane Container>/Documents/ig_session.json`
   - **Shared drop folder**: `/var/jb/var/mobile/Media/IGTokenInjector/ig_session.json`
     *(If using the shared folder, ensure it is writable by `mobile`: `chown -R mobile:mobile /var/jb/var/mobile/Media/IGTokenInjector`.)*
2. Switch to the target **Crane** container and launch Instagram.
3. The tweak automatically applies the session on startup and renames the file to `ig_session.applied.json`.

### Inspecting / Exporting Cookies

Double-tap with **3 fingers** and tap **Inspect / Export Current Cookies** to copy the active container's Instagram cookies (and active `authorization` header, if set) to the clipboard or save them to `<Container>/Documents/ig_session.export.json`.

---

## Session Bundle Schema (`ig_session.json`)

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `cookies` | Array, Object, or Cookie string | Optional | Array of `{name, value, domain, path, secure, httpOnly, expires}` or map of `{name: value}` (defaults to `.instagram.com`). |
| `clear_existing_cookies` | Boolean | Optional | If `true`, removes all existing `instagram.com` cookies before injecting. Defaults to `false` (replaces matching cookie names only). |
| `cookie_domains` | Array of strings | Optional | Domains used when `cookies` is a simple key-value dictionary. Defaults to `[".instagram.com"]`. |
| `authorization` | String or `null` | Optional | Sets a persistent per-container `Authorization` header override (e.g., `Bearer IGT:2:...`). Set to `""` or `null` to clear. |
| `keychain` | Array of objects | Optional | Each item supports `service`, `account`, `value` (UTF-8) or `data` (base64), optional `accessGroup`, `accessible`, `label`, `generic`. |
| `user_defaults` | Object | Optional | Keys/values written to `NSUserDefaults.standardUserDefaults` (`null` deletes a key). |
