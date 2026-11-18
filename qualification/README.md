# Real libflatpak qualification

`real-flatpak.sh BINARY WORKDIR` runs the built `enzimos-app-permissions`
against real libflatpak in a private user installation under an empty WORKDIR.
It builds a one-file runtime and app into an unsigned local repository, then
checks: install review, refusal of a stale review with nothing deployed, a
reviewed install that writes a restriction before deployment and streams
progress, an update review that flags new access, and a reviewed update. The runtime, app, user and system installations are fixtures under WORKDIR.
