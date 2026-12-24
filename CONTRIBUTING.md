# Contributing to Polytech ID

Thanks for contributing. Polytech ID is an identity system, so security rules come first.

## Security Rules

- Never commit private keys, seed phrases, passwords, or tokens.
- Never modify the genesis record or `polytech-final.json`.
- Never change hashes, DIDs, counters, or `chainHead` by hand.
- If you find a security issue, do not open a public issue with exploit details. Contact the maintainer privately first.

## Before You Start

1. Fork the repository.
2. Create a branch: `git checkout -b fix/short-description`
3. Make one focused change per pull request.

## Run Locally

```sh
python -m http.server 8000
Open `http://localhost:8000`
```

## Verify Your Change

Run before opening a pull request:

```sh
python verify.py
python rubric.py
```

Both must pass. Paste the output in your pull request.

## Pull Request Checklist

- [ ] No private keys or secrets committed
- [ ] Genesis and `polytech-final.json` unchanged
- [ ] `verify.py` passes
- [ ] `rubric.py` passes
- [ ] Change is explained clearly
- [ ] Screenshots added for visual changes

## Good Contributions

- Bug fixes with a clear reproduction
- Documentation improvements
- Tests for verification, counters, and replay protection
- Accessibility and visual improvements that do not change identity logic

## Documentation and Accessibility

- Use clear language and descriptive headings.
- Keep instructions consistent with the current interface.
- Check links and spelling before submitting changes.
- Use readable text, clear labels, and sufficient color contrast.
- Include screenshots for visual changes when helpful.
