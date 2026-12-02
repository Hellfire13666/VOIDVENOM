# VOIDVENOM // CHROMATIC PRISM

**SWEET SPOT 08 · DEEP SPECTRUM**

A Linux terminal and local HTML research cockpit for public reference material, privacy education and document study.

## Mandatory installation recipe (Debian / Ubuntu)

Run these commands in a terminal on a fresh installation:

```bash
sudo apt update && sudo apt install -y git python3 python3-pil chafa ca-certificates && git clone https://github.com/Hellfire13666/VOIDVENOM.git && cd VOIDVENOM && bash install.sh
```

The installer refuses to overwrite an existing installation. It installs the two engines together, preserves embedded artwork and leaves browser opening manual. Internet access is needed for public data providers. Provider availability and result counts vary.

If your shell does not already include the local executable directory, add the following to your shell configuration and reload it:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

## Start

```bash
voidvenom
```

| Menu | Function |
| --- | --- |
| 01 | Privacy Prism: public registration and DNS information, privacy education; existing website-review scope is unchanged. |
| 02 | Voidreign: eight public reference providers, with paginated terminal results and optional HTML report. |
| 03 | Violet Shell: local HTML research viewer and document-study controls. |
| 00 | Exit. |

## Usage recipes

1. **Privacy education:** select 01 and enter a domain you own or administer. Review registration and DNS information. Do not interpret missing data as proof of vulnerability.
2. **Academic research:** select 02 and enter a topic such as ocean conservation. Use N/P for result pages and Enter to continue. Choose whether to save the report and whether to load the HTML viewer independently.
3. **Local research cockpit:** select 03. Open the printed HTML path manually in a modern browser. The viewer is stored at `$HOME/.local/share/voidvenom/VIOLET-SHELL.html`.
4. **Chromatic Decoder:** paste a research passage or use the supported public reference reader. Review terminology, dates and context.
5. **Prism Dive:** select a term and use context, definition or study controls.
6. **Deep Spectrum:** select Concepts, Authors, Dates, Sources, Context or Abstracts. Results depend on the document's available information.

The eight reference providers are Wikipedia, Open Library, Crossref, OpenAlex, Europe PMC, Internet Archive, Art Institute Chicago and TVmaze.

## Privacy and operation

Research reports stay local unless you choose to share them. Do not publish personal reports or local configuration. Public provider requests disclose the query to those providers. Use the tools responsibly and respect provider terms. No browser is launched automatically by the installed edition.

## Dependencies

Python 3, Pillow, Chafa, Git (for cloning), CA certificates and a modern browser for the HTML viewer. Python network requests use the standard library. No third-party Python search library is required.

## Maintainer

Hellfire13666
