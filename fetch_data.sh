#!/bin/bash
# Download every public input into data/. Safe to rerun: finished files are skipped.
# Needs bash, curl, git, and the venv from requirements.txt. About 14 GB and an hour or two.
set -e
cd "$(dirname "$0")"
PY=.venv/Scripts/python
[ -x "$PY" ] || PY=.venv/bin/python
mkdir -p data/epss data/nvd data/sources/circl_raw

# EPSS daily scores, 2021-04-14 to yesterday. Nine days are missing upstream.
d=2021-04-14; end=$(date +%F)
while [ "$d" \< "$end" ]; do echo "$d"; d=$(date -d "$d +1 day" +%F); done |
  xargs -P 8 -I{} sh -c 'f=data/epss/epss_scores-{}.csv.gz; [ -s $f ] ||
    curl -sf --retry 3 -o $f https://epss.empiricalsecurity.com/epss_scores-{}.csv.gz; true'

curl -sfL -o data/kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
curl -sfL -o data/kev.csv https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv
for y in $(seq 2002 "$(date +%Y)"); do
  curl -sfL --retry 3 -o "data/nvd/nvdcve-2.0-$y.json.gz" "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-$y.json.gz"
done
curl -sfL -o data/sources/exploitdb_files_exploits.csv \
  https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv

clone() { [ -d "$2" ] || git clone -q $3 "$1" "$2"; }
clone https://github.com/cisagov/kev-data data/kev-data
clone https://github.com/nomi-sec/PoC-in-GitHub data/sources/poc-history
clone data/sources/poc-history data/sources/poc-in-github
clone https://github.com/projectdiscovery/nuclei-templates data/sources/nuclei-templates --filter=blob:none
clone https://github.com/rapid7/metasploit-framework data/sources/metasploit --filter=blob:none
clone https://github.com/cisagov/vulnrichment data/sources/vulnrichment

# CIRCL sightings bulk dump, about 4.5 GB. circl_build.py --fetch tops it up from the API.
curl -sfL --retry 5 -C - -o data/sources/circl_raw/sightings.ndjson \
  https://vulnerability.circl.lu/dumps/sightings.ndjson

$PY msrc_fetch.py
$PY hn_fetch.py
