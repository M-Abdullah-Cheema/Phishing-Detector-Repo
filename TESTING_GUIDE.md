# PhishGuard testing guide

How to test the extension on real Gmail and prepare the instructor demo. The timed presentation script is in [`DEMO_GUIDE.md`](DEMO_GUIDE.md).

## Part 1: Install in your normal Chrome (2 minutes)

1. Open Chrome and go to `chrome://extensions`.
2. Turn on **Developer mode** (the switch in the top-right corner).
3. Click **Load unpacked** and select the project folder (`IS project`).
4. Click the puzzle-piece icon in the toolbar and **pin** PhishGuard, so its badge is visible.
5. Open or **refresh** `https://mail.google.com`. The extension only works in Gmail tabs opened or reloaded after it is installed.

After any code change (or after pulling a new version), click the reload icon on the PhishGuard card in `chrome://extensions`, then refresh Gmail. The card shows the version; it should be **1.1.0** or later.

## Part 2: Test on live Gmail (10 minutes)

You need a **second Gmail account** (yours or a classmate's) to send test emails to your main one.

### Step 1: Benign email

Open any normal email, such as a university notice or a GitHub email.

- Expected: a green **Low risk** banner above the email and `OK` on the toolbar icon.
- Press **F12**, open the **Console** tab and type `PhishGuard` in the filter box. There should be no "Gmail markup differs" warning. If there is one, copy it.

### Step 2: Suspicious email

In the second account, change the sender name to **Amazon Support** (Settings ⚙ → See all settings → Accounts → "Send mail as" → edit info). Then send:

> Subject: Order problem
> Body: There was a problem with your recent order. Reply to resolve it.

- Expected: an orange banner, a `?` badge and a score of 40. Clicking **Why?** shows "Sender claims to be Amazon but uses another domain".

### Step 3: Phishing email with a disguised link

Change the sender name to **PayPal Security** and send:

> Subject: Account notice
> Body: Dear Customer, unusual activity was detected. Please verify your account within 24 hours or your account will be suspended.

Add a disguised link: press **Ctrl+K** in the compose window and fill in

- **Text to display:** `https://www.paypal.com/signin`
- **Web address:** `http://paypa1-security.com/login` (the domain does not need to exist; nobody should click it)

Expected: a red banner, a `!` badge, a score of 100, and the reasons shown with their points.

### Step 4: Prize / lottery scam (no links, no brand)

Restore a normal sender name and send:

> Subject: U just won a Lottery
> Body: Congratulations! To receive ur lump sum of payments u should be giving us ur details info and payment details as well with a picture of u.

- Expected: a red banner, a `!` badge and a score of 70, with "Promises a prize, lottery win or large sum of money" and "Asks for passwords, payment or personal data".
- This is the real email that scored 0 in the first live test; it is fixed in v1.1.0.

### Step 5: Trust sender

On the red email from Step 3, click **Trust sender** and confirm.

- Expected: the banner turns blue.
- Click the toolbar icon. The popup lists the address under trusted senders. Click **Remove**; the banner turns red again.

### Step 6: Clean up

Change the second account's display name back to normal.

### If something does not work

Note:

- what you expected and what you saw instead (a screenshot of the banner helps)
- any red errors or `[PhishGuard]` warnings from the Console

The most likely cause is Gmail's page structure differing from what the adapter expects, which is a small fix in `providers/gmail.js`. A wrong score is a fix in `analyzer.js` plus a new fixture in `tests/fixtures/`.

The dangerous-attachment rule cannot be tested on live Gmail, because Gmail blocks `.exe` files. Use the offline demo (`npm run demo`) for that.

## Results log

| Date | Step | Expected | Observed | Status |
| --- | --- | --- | --- | --- |
| first live test | Banner injection on real Gmail | Banner above the email | Banner shown | Pass |
| first live test | "U just won a Lottery" scam | Red, likely phishing | Low risk 0/100 | Fixed in v1.1.0 (now 70/100) |
| | Step 1 benign | Green, `OK` | | |
| | Step 2 suspicious | Orange, 40 | | |
| | Step 3 phishing | Red, 100 | | |
| | Step 4 lottery | Red, 70 | | |
| | Step 5 trust / remove | Blue, then red | | |

## Part 3: Demo for the instructor

### The day before

- Send the test emails in advance so they are already in the inbox. Star them so you can find them quickly.
- While you have internet, prepare the offline backup once:

  ```
  cd tests/e2e
  npm install
  npx playwright install chromium
  ```

- Rehearse once with a timer.

### During the demo (about 4 minutes)

1. **Threat (30 s):** phishing copies brands, uses look-alike domains and hides links.
2. **Design (45 s):** analysis is local with zero network calls; the service worker keeps state in `chrome.storage.local`; banners use only `textContent` (XSS-safe); permissions are minimal.
3. **Live demo (about 1 min 45 s):** green email → orange email (click **Why?**) → red email (point out each reason's points) → lottery scam → **Trust sender** and **Remove**.
4. **Results (40 s):** open `EVALUATION.md`: 92.3% accuracy, 94.7% precision, 90.0% recall on 39 labeled emails.
5. **Limitations (20 s):** Gmail's markup can change, SPF/DKIM headers are not visible in the page, and newsletters with tracking links can cause false alarms.

### If Wi-Fi or Gmail fails

Run `npm run demo` in the project folder. It opens Chromium with the real extension and sample emails, including the `.exe` attachment case, and needs no internet.

### What to submit

- The GitHub link: [Phishing-Detector-Repo](https://github.com/M-Abdullah-Cheema/Phishing-Detector-Repo).
- The zip from `npm run package` (`phishguard-extension.zip`), which can be loaded with **Load unpacked** after extracting it.
- `EVALUATION.md` for the report.

## Automated checks

| Command | What it checks |
| --- | --- |
| `npm test` | 53 Node unit tests |
| `npm run evaluate` | Metrics on the labeled set; regenerates `EVALUATION.md` |
| `npm run check-manifest` | Manifest V3 and store-readiness checks |
| `npm run test:e2e` | Real-Chromium smoke test: banner, badge, popup, storage, cleanup |
| `tests/test-runner.html` (served over HTTP) | Browser unit tests, including the Gmail adapter |
