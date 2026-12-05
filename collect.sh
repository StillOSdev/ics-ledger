#!/bin/bash
# hourly: pull CISA's CSAF OT history + the KEV catalog, append signed changes, publish if anything changed
set -e
cd /home/marcus/build/ics-ledger
node index.cjs collect /home/marcus/build/csaf-src /home/marcus/build/kev-src
node index.cjs findings > record/findings.json
node index.cjs verify > /dev/null
if [ -n "$(git status --porcelain record)" ]; then
  git add record
  git -c user.name="Marcus Still" -c user.email=info@stillosdigitalholdings.com commit -qm "record: $(date -u +%Y-%m-%dT%H:%MZ)"
  git push -q
fi
