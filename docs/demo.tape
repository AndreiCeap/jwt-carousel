# Records docs/demo.gif from one live run: vhs docs/demo.tape   (about 25 API calls, needs a filled-in .env)
Output docs/demo.gif
Set Shell bash
Set Width 1200
Set Height 675
Set FontSize 19
Set Theme "TokyoNight"
Set WindowBar ColorfulRight
Set Padding 20
Set TypingSpeed 25ms

Hide
Type "export PS1='[andrei]> '; . docs/demo.sh; clear" Enter
Wait@30s
Show
Type "# THREAT: your JWT signing key leaks. Rotate it, and everyone gets logged out?" Enter
Sleep 1s
Type "ALICE=$(login alice); kid $ALICE" Enter
Wait@20s
Sleep 1s
Type "# DEFENSE: a new 1Claw secret version. The version number is the new kid." Enter
Type "npm run -s rotate" Enter
Wait@20s
Sleep 1500ms
Type "BOB=$(login bob); kid $BOB" Enter
Wait@20s
Type "me $ALICE; me $BOB" Enter
Wait@20s
Sleep 2s
Type "# Both still in, no restart. Grace period over: retire the old key." Enter
Type "npm run -s retire -- $K" Enter
Wait@20s
Sleep 1500ms
Type "me $ALICE; me $BOB" Enter
Wait@20s
Sleep 2s
Type "# RESULT: the leaked key is dead. Only its own tokens went with it." Enter
Type "npm run -s keys" Enter
Wait@20s
Sleep 5s
Hide
Type "kill %1; rm /tmp/jwt.log" Enter
