# jwt-inspector

Decode and inspect a JSON Web Token (JWT) **locally** — header, claims,
expiry countdown, and warnings for footguns like `alg: none` or a token
that never expires. No pasting live tokens into a website, no network,
zero dependencies.

> Decoding is **not** verification. Anyone can forge an unsigned payload;
> only the issuer's signature proves a token is genuine. This tool shows
> what a token *says*, never that it is valid.

## Try it in 1 minute

```bash
git clone https://github.com/kangrian07-wq/jwt-inspector
cd jwt-inspector
python3 jwt_inspector.py < examples/demo-token.txt
```

Prefer stdin for real tokens so they stay out of your shell history:

```bash
pbpaste | python3 jwt_inspector.py          # macOS clipboard
xclip -o -selection clipboard | python3 jwt_inspector.py   # Linux/X11
python3 jwt_inspector.py --json < token.txt # machine-readable output
```

A `Bearer ` prefix is accepted and stripped.

## What it checks

- Header and payload decoded as pretty JSON
- `exp` — expired how long ago, or expires in how long (exit code `1` if expired)
- `nbf` — warns if the token is not valid yet
- `iat` — shown as a readable UTC timestamp
- `alg: none`, missing `alg`, empty signature, or missing `exp` — warned loudly

Exit code is `1` when the token is expired or any warning fires, so it can
gate a script or CI step; `2` when no token is given.

## Tests

```bash
python3 -m unittest -v
```

## License

MIT
