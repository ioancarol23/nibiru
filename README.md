# Cheia: ticketing anti-fraudă (prototip)

Bilete legate de o identitate verificată (CNP tokenizat cu HMAC, niciodată stocat) și de cheia ECDSA a unui singur telefon.
Revânzare doar în platformă, cu CNP-ul cumpărătorului și escrow Stripe. QR rotativ la 10 s, scanat cu camera.
Registru de proprietate în lanț de hash-uri, ancorat pe Bitcoin prin OpenTimestamps.

**Toate datele sunt fictive. Nu introduce CNP-uri reale.**

## Stack
- Cloudflare Worker (static assets + API) și Durable Object cu SQLite (o singură sursă de adevăr, scrieri serializate)
- Stripe în modul test (PaymentIntents cu Idempotency-Key; revânzare cu `capture_method=manual`)
- WebCrypto: HMAC-SHA256, PBKDF2, ECDSA P-256; jsQR pentru cameră; qrcode-generator pentru QR

## Rulare locală
```
npm install
npx wrangler dev
```
Fără chei Stripe, plățile sunt simulate; restul rulează real.

## Deploy (Cloudflare Workers Builds)
1. Cloudflare → Workers & Pages → Create → Import a repository → acest repo.
2. Settings → Variables and Secrets:
   - `STRIPE_SK` (Secret) = `sk_test_…`
   - `STRIPE_PK` (Text) = `pk_test_…`
   - `ORG_KEY` (Secret) = o parolă lungă, pentru panoul de organizator (#organizator). Fără ea, panoul e doar în citire.
   - opțional `PEPPER` (Secret, 64 caractere hex) și `PLATFORM_JWK` (Secret, cheie privată ECDSA P-256 în format JWK). Dacă lipsesc, se generează la prima pornire și se păstrează în Durable Object.

## API
| Metodă | Cale | Ce face |
|---|---|---|
| GET | /api/config | eveniment, stoc, modul de plată, cheia publică a platformei |
| POST | /api/signup, /api/login | cont cu CNP (tokenizat) + PIN + cheia publică a telefonului |
| POST | /api/orders | rezervare atomică de stoc, idempotentă (`idem`) |
| POST | /api/orders/:id/confirm | verifică plata, emite biletul semnat (idempotent) |
| POST | /api/tickets/:id/list, /unlist, /buy | revânzare cu plafon de 110% și confirmarea CNP-ului |
| POST | /api/resale/:id/complete | transfer, re-semnare, încasare escrow |
| POST | /api/gate/scan | 8 verificări, tranziție atomică valid → intrat |
| GET | /api/ledger, /api/anchors | registrul public și ancorele |
| POST | /api/anchor | rădăcina Merkle → OpenTimestamps (și cron orar) |
| POST | /api/queue/join | intrare în coadă: incrementare atomică într-un shard, întoarce un token semnat |
| GET | /api/queue/status?token= | loc, oameni înainte, ETA; permis când e rândul tău (calculat fără bază de date) |
| GET | /api/org/overview, /api/org/queue | cifre live pentru organizator (publice, doar citire) |
| POST | /api/org/events, /api/org/events/:id | creare eveniment, plafon, limită per identitate, coadă (cer `x-org-key`) |

## Test de încărcare
```
node loadtest/queue.mjs https://ADRESA.workers.dev --event lf27 --users 2000 --concurrency 200 --org-key CHEIA --rate 50
```
Fără dependențe (Node 18+). Pe planul gratuit Cloudflare (~100.000 de cereri pe zi) păstrează testele live mici;
testele mari se rulează local cu `npx wrangler dev`. Ultimul rezultat publicat: `public/measured.json`.
