# Password Strength Checker

Evaluates a password's strength and gives suggestions to improve it.
Built with HTML, CSS, JavaScript and Node.js (no extra packages needed).

## Run it

1. Install Node.js 16 or newer.
2. In this folder, run:

   npm start

3. Open http://localhost:3000

To check the logic without the browser, run `npm test`.

## Project structure

    password-strength-checker/
    ├── server.js        Node.js web server and API routes
    ├── checker.js       Password analysis (the scoring logic)
    ├── test.js          Quick tests for the scoring logic
    ├── package.json
    └── public/
        ├── index.html   Page structure
        ├── style.css    Styling
        └── script.js    Sends the password to the server and shows the result

## How it works

The browser sends the password to `POST /api/check`. The server returns:

- a strength level (Very weak to Very strong) and a score out of 100
- a checklist of requirements (length, lowercase, uppercase, number, symbol, no patterns)
- specific suggestions to improve the password
- an estimated entropy in bits and an estimated time to crack

Scoring in `checker.js`:

1. Entropy = usable length x log2(size of the character pool).
2. Characters that follow a predictable pattern add no strength: repeats (aaa),
   sequences (abc, 321), keyboard runs (qwerty) and common words (password, sunshine).
3. Passwords on the common-password list are capped at a very low score. Simple
   swaps like p@ssw0rd are recognised.
4. Levels by entropy: under 28 very weak, 28-44 weak, 45-59 fair, 60-79 strong, 80+ very strong.

`GET /api/generate` returns a random 16-character password made with Node's `crypto` module.

## Privacy

The password is analysed in memory only. It is never logged, stored or cached.
