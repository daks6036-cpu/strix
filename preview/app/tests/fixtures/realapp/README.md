# Fixture Shop

A tiny stdlib-Python shop used as a realistic review target: product
search, item pages, file downloads, login and a small JSON API.

## Run it

```
python3 app.py
```

Then open http://127.0.0.1:8000/ — no dependencies, nothing to install.

## Tests

```
python3 -m unittest discover -s tests
```

## Layout

- `app.py` — the whole WSGI application (search, files, admin, login, API)
- `tests/` — unittest suite exercising the WSGI callable directly
- `node/` — a tiny Node variant of the same surface
