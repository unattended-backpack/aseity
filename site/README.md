# The hub's page

A static site: one page that rebuilds every machine on a hub from the chain's logs, in the browser. Astro builds it and
Svelte runs it.

    npm ci             once
    npm run dev        the page on http://127.0.0.1:18561/, reloading as files change
    npm run build      the site, into dist/
    npm run check      types
    npm test           unit tests

`make wasm`, in the folder above, comes before any of them: the build takes the WebAssembly module from `../web/pkg`.

For `npm run dev` to show a hub, name an operator: `HUB_URL=http://127.0.0.1:18550 npm run dev`. Posts and
settlements from a connected wallet are real.

The page a local operator serves is in `../artifacts/site-live`, and only `make publish-site` changes it.

## Serving it

`dist/` works from any static host, at any path: every path in it is relative (`relative.mjs`), and which machine is open
is in the address after the `#`. Beside `index.html` goes a `config.json` that says which hub to follow:

    {"chain": 1337, "hub": "0x…", "rpc": "http://…", "from": 28783, "apps": {"brainfuck": "0x…", "coins": "0x…"},
     "ws": "wss://…", "operator": false}

The page never reads through `rpc`, and there may be none: for privacy it reads the chain only through the wallet
connected, or an RPC URL given in its settings (`reads.svelte.ts`). A wallet is offered `rpc` only when it is on this
machine.

Nor does it use `ws` or `operator`: whoever reads the page chooses an operator.

`suggestions.json`, also beside `index.html`, lists addresses the page shows with a copy icon under the two boxes, and
asks nothing of. It comes from `public/` and can be changed without a build:

    {"rpc": ["https://…"], "operator": ["wss://…"]}

## Posting and settling

Everything is sent from the browser's wallet: no operator posts, settles or pays for the page. A post goes straight to the hub. A
settlement is two clicks: the operator proves everything that waits and names the transactions, and then the account
sends them, one after another. One stopped part way goes on from where the chain is, after a reload too.

The operator may be anyone's, so it is not trusted with the account. Every transaction it names must go to the hub, to
settle, or to the hub's verifier, or none is sent (`refusal` in `frames.ts`). No value is ever sent, and each
transaction's gas is worked out here first, so one that would fail is not paid for. What the page does not do is check
the proofs: that a message is proven, before it lands, is the operator's word.

A private message through the vault is two entries (`lib/private.ts`): a commitment, posted from the account with
wei (its first stream empty, its second 32 bytes), and the reveal that opens it, handed to the operator over the
WebSocket. On a coins machine the page does both: the deposit is made here, its commitment computed, and the reveal
kept in this browser's storage until it is handed over. On a Brainfuck machine the run that opens it is proven by
`hubsettle private`, whose output is pasted in. The run view shows the two as a pair, and a commitment settled with no
reveal as unopened: its wei is an exit, withdrawn under Exits.

## Where things are

    src/pages/index.astro   the page
    src/layouts/            its head and foot
    src/styles/site.css     every style: components use these classes and have none of their own
    src/lib/                the hub, read and put together; no markup
      hub.svelte.ts           reads the chain and the operator, once a second
      survey.ts               turns what was read into what is shown
      ladder.ts               posted, proven, landed, safe, finalized
      posting.ts              the one place the page posts
      private.ts              which messages are private commitments and reveals, paired
      settling.svelte.ts      a settlement sent from this page's account
      account.svelte.ts       that account
      link.svelte.ts          the operator's WebSocket; frames.ts reads what it says, and address.ts what it is called
      proofs.svelte.ts        the proofs of messages, kept in this browser
    src/components/         what every machine's view uses
    src/apps/               one folder an app

## Adding an app

Make a folder in `src/apps/` with an `app.ts` (what its machines and messages are, in words) and three components: `View`
(a machine's own sections), `Glance` (its state on its card) and `Opened` (a message, opened). Name them in
`src/apps/index.ts` and `src/apps/views.ts`, under the name the replica gives the app.

## Rules

- What a message holds is whatever someone posted: it reaches the page as text, never through `{@html}`.
- Whatever should outlive a view (a draft, an opened row, a scroll) goes in `kept()`: a view is thrown away when another
  opens.
- Svelte drops spaces at the ends of an element: `<span> in 2 coins</span>` loses the first one.
