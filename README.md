# ESET PROTECT Lucene Translator

A Chromium side panel that turns supported plain-English security searches into Lucene queries for ESET PROTECT Advanced Search. Translation runs locally in the browser.

## Install

1. Download and extract [the v0.9.0 extension ZIP](https://github.com/F-Farho/ESET-PROTECT-Lucene-Translator/releases/tag/v0.9.0).
2. Open `chrome://extensions` in Chrome and enable **Developer mode**.
3. Click **Load unpacked** and select the extracted `xdr` folder.
4. Open the extension, enter a search, and copy the generated query into ESET PROTECT Advanced Search.

For a source checkout, select the repository root in step 3.

## Example

Enter **Find all exe that has the name App.exe** to generate `process.name:"App.exe"`.

The extension supports a defined English grammar, common hunting templates, and explicit field names. Check the interpreted conditions before running the query. Results depend on the fields and data available in your environment.

See the [extension guide](./README.txt) for supported wording and how to run tests, and the [catalogue of 100 analyst queries](./Analyst-Query-Catalogue.md) for examples.
