# Helpers for docs/demo.tape:  . docs/demo.sh
A=127.0.0.1:4242
login() { curl -s $A/login -d "{\"user\":\"$1\"}" | sed 's/.*:"//; s/".*//'; }
kid() { node -p 'Buffer.from(process.argv[1].split(".")[0], "base64url").toString()' "$1"; }
me() { curl -s $A/me -H "Authorization: Bearer $1"; }
KEY_TTL_SECONDS=1 npm run -s serve > /tmp/jwt.log &
until grep -q http /tmp/jwt.log; do sleep 1; done
K=$(npm run -s keys | awk '/signing/{print $2}')
