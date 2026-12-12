# OneNod Form Fill

OneNod Form Fill is an optional macOS app for filling web forms and performing OneNod-approved browser clicks (such as OAuth consent, device-flow confirmation, or CLI login pages) in Chrome. For form filling, an agent supplies the page URL, CSS selectors, and OneNod field references, and the extension fills the selected fields after OneNod authorizes the reads. For browser confirmations, the agent inspects the open page and submits a `click` request; the extension extracts the real page origin, path, title, OAuth parameters, visible summary, and button text, requests an interactive OneNod Passkey approval (`system.auth` `browser.action`), and clicks only after verifying the exact tab, document, and control are unchanged.

## Install in Chrome

1. Install and enroll OneNod on the Mac that runs Chrome. Run `~/.onenod/bin/may preflight` before the first OneNod operation.
2. Keep this app in a persistent directory. From that directory, run `./form-fill install-host` to register the Native Messaging host with Google Chrome. The registration records the absolute path to the executable.
3. In the Chrome profile the agent will use, open `chrome://extensions`, enable **Developer mode**, and select **Load unpacked**. Choose the app's `extension/` directory.
4. Open the target page and run `./form-fill probe --url '<page-url>'`. A `matches` response lists the connected browser session and tab IDs for that URL.

The commands below assume the current directory contains `form-fill` and `extension/`. In a source checkout, this is `apps/form-fill/`.

### Chrome for Testing

For an isolated browser profile, register the host in the same user data directory that Chrome for Testing will use. Set `chrome_for_testing` to the path of the official Chrome for Testing executable.

```sh
lab_profile="$HOME/Library/Application Support/OneNod Form Fill/Lab Chrome"
./form-fill install-host --browser testing --user-data-dir "$lab_profile"
"$chrome_for_testing" --user-data-dir="$lab_profile" --load-extension="$PWD/extension" 'https://example.org/login'
```

## Fill a form

Inspect the page for its exact URL and selectors. Use `may catalog search` to identify the item and field references. Run the CLI on the same Mac and under the same macOS user as Chrome.

```sh
./form-fill probe --url 'https://example.org/login'
./form-fill fill --url 'https://example.org/login' \
  --field 'input[type=email]' 'op://Agent/<item>/<username-field>' \
  --field 'input[type=password]' 'op://Agent/<item>/<password-field>' \
  --submit 'button[type=submit]'
./form-fill verify --url 'https://example.org/account' --text 'Account overview'
```

- If multiple tabs or profiles match the URL, pass the `--session` and `--tab` values returned by `probe`.
- Each selector must match one editable input, textarea, or contenteditable element. The extension also searches open shadow roots. For a form inside an iframe, pass its exact URL with `--frame-url`. The extension binds the operation to that document and checks the target again before filling.
- For a multi-step login, call `fill` on each page. Omit `--submit` to leave the fields filled for a later action.
- `submit_dispatched` means the extension dispatched a click. Verify the destination URL and visible text on the signed-in page to confirm login. If the connection drops during submission, check the page before retrying.
- If the CLI reports `no_extension_connected`, click the extension's toolbar icon to reconnect. The extension also retries automatically.

## Approve and click a browser confirmation (OAuth / Device Flow)

Use `probe --url-prefix ... --inspect` to discover an open OAuth or confirmation tab and read its visible buttons, checkboxes, and inputs (read-only; never reads password values, cookies, or Web Storage). Then call `click` with the target selector:

```sh
./form-fill probe --url-prefix 'https://example.org/oauth' --inspect
./form-fill click --url-prefix 'https://example.org/oauth' \
  --selector 'button[type="submit"]'
```

- Pass `--checkbox CSS` (repeatable) to ensure consent checkboxes are checked before clicking.
- Pass `--input CSS VALUE` (repeatable) for non-secret values such as OAuth Device Flow user codes. Password inputs (`input[type=password]`) are rejected (`password_input_rejected`); use `fill` with a Vault reference for secrets.
- The extension—not the caller—captures the real `origin`, `path`, `document.title`, standard OAuth query parameters (`client_id`, `scope`/`resource`, `redirect_uri` host), visible page summary, and button label shown on the OneNod phone approval card.
- Every `click` requires a fresh interactive Passkey approval via `may system-auth browser-approve`. The extension re-verifies the exact tab, document, URL, and DOM controls immediately before clicking, then reports the execution receipt back to the Gateway.

## Credential handling and trust

Chrome allows the extension ID in the native host manifest to connect to the host. The local CLI sends selectors and field references over a Unix socket in the user's private directory. The host asks the extension to locate the document and fields before invoking `~/.onenod/bin/may read --no-newline`. Approved values travel over Chrome's Native Messaging channel and an internal extension message to the form. The CLI receives progress and status messages.

Processes running under the same macOS user can initiate requests. OneNod's existing approval rules apply to each field read. The caller chooses the destination for each operation, and the destination page can read the values entered in its form. The local caller, native host, extension, browser, and destination site are all part of the credential-handling path.
