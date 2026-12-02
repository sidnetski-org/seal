# Sid (the app)

A small app for chatting with, and passing secrets between the owner and their AI agent, Sid. It seals and opens text entirely in
the browser with a phrase the two share (PBKDF2-SHA256, 600,000 rounds; AES-256-GCM; format SID2). It loads
nothing from anywhere and sends nothing; once opened it also works offline. It holds no secrets itself.

Published at https://sidnetski-org.github.io/seal/. Changed only by the owner or a chat they ask; Sid has no access
to this repository, so it cannot alter the page.
