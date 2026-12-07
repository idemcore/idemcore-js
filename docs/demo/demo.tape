# Regenerate the README demo with charmbracelet/vhs:
#   export IDEMCORE_API_KEY=...     # set off-camera; never typed in the tape
#   vhs docs/demo/demo.tape         # run from the repo root
Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 17
Set Width 1240
Set Height 600
Set Padding 20
Set TypingSpeed 20ms
Set Theme "Dracula"

Hide
Type "export REPO=$PWD; export PS1='$ '; cd $(mktemp -d) && npm init -y >/dev/null && cp $REPO/docs/demo/quickstart.mjs . && clear"
Enter
Sleep 1s
Show

Type "npm install @idemcore/sdk@0.3.2"
Enter
Wait+Screen /packages in/
Sleep 400ms
Type "cat quickstart.mjs"
Enter
Sleep 2s
Type "node quickstart.mjs"
Enter
Wait+Screen@90s /verifyLocal ok: (true|false)/
Sleep 2.5s
