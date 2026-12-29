# Contributing

Thank you for helping. For a larger change please open an issue first.

## Set up

You need Node.js 22 or newer.

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
npm ci
npm run dev        # http://127.0.0.1:3000, data in memory, no sign-in
```

Development needs no `.env`. A server without `ISHASTRA_API_KEY` and without a database accepts everybody, so it can be reached only from your own computer.

## Check your change

```bash
npm run lint       # ESLint and types
npm test
npm run test:coverage   # what CI runs: fails below 85 % of lines or 70 % of branches
```

The tests that need PostgreSQL are skipped unless you name a server on which they may create and drop their own databases:

```bash
docker run -d --name ishastra-test-db -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test postgres:16-alpine
ISHASTRA_TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/postgres npm test
```

The backup test also needs `pg_dump` of the same major version.

## Rules

- Every connection to a target goes through `checkScopeGate()` and the helpers in `lib/ssrf_guard.js`, or through the filtering proxy.
- A check that did not reach its target is `unreachable`, never `ok`. A control is proven only by current evidence.
- Invalid input gets a 400 with a sentence that helps. It is not changed silently.
- Answers, logs and browser storage contain no secrets.
- In the dashboard write HTML with the `html` template from `public/js/dom.js`, which escapes values. Do not use `window.alert`, `confirm`, `prompt` or `open`. CI checks this.
- Write the product name `IshAstra`, and cite the NTA byelaw as 2077.
- A fix comes with a test that failed before.
- Do not change a file in `drizzle/` that was released. Add a new one.

## Pull requests

1. Branch from `main`.
2. Sign off each commit with `git commit -s`. This certifies the [Developer Certificate of Origin](DCO); CI requires it.
3. Update the documents and [CHANGELOG.md](CHANGELOG.md) when behavior changes.

You keep the copyright of your contribution and give it to the project under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). IshAstra then publishes it under the [GNU AGPL 3.0](LICENSE), and may also offer it to companies under a commercial license, which pays for the work on the project. The folder `ee/` has [another license](ee/LICENSE), so it takes no changes from outside. Please open an issue instead. Code outside `ee/` must work without that folder; `tests/editions.test.js` checks this.
