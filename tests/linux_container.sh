#!/usr/bin/env bash
# Run from the source root on x86_64 with unprivileged user namespaces and rpm-build.
# DPKG_ROOT points at an unpacked Debian dpkg package when the host has no dpkg.
set -euo pipefail
kind=${1:?expected deb or rpm}
[[ "$kind" == deb || "$kind" == rpm ]]
binary=$(realpath "${2:-build/tests/desktopupdater_native_tests}")
dpkg_root=${DPKG_ROOT:-/}
if [[ $$ != 1 ]]; then
  exec unshare --user --map-root-user --mount --pid --fork --mount-proc --net "$0" "$kind" "$binary"
fi
[[ $(id -u) == 0 && $(uname -m) == x86_64 ]]
unset DPKG_ROOT
mount --make-rprivate /
mount -t tmpfs tmpfs /mnt
root=/mnt
mkdir -p "$root"/{dev,etc,proc,usr/{lib/{rpm,sysimage/rpm},lib64,bin,share/dpkg},lib64,tmp,root,opt,var/lib/dpkg/{info,updates,parts,triggers}}
for path in /usr/lib64 /proc; do
  mount --bind "$path" "$root$path"
  mount -o remount,bind,ro "$root$path"
done
for device in null urandom zero; do
  touch "$root/dev/$device"
  mount --bind "/dev/$device" "$root/dev/$device"
done
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
ln -s /usr/lib64/libbz2.so.1 "$root/lib64/libbz2.so.1.0"
ln -s usr/bin "$root/bin"
ln -s usr/bin "$root/sbin"
ln -s bin "$root/usr/sbin"
cp -L /usr/bin/{sh,tar,rm,ldconfig,diff} "$root/usr/bin/"
cp "$binary" "$root/test"
touch "$root/container-fixture"
printf 'root:x:0:0:root:/root:/bin/sh\n' > "$root/etc/passwd"
printf 'root:x:0:\n' > "$root/etc/group"
# Simulate only the desktop authorization decision in this disposable user namespace.
cat > "$root/usr/bin/pkexec" <<'SH'
#!/bin/sh
[ "$1" = "--disable-internal-agent" ] || exit 127
shift
exec "$@"
SH
chmod 755 "$root/usr/bin/pkexec"
if [[ "$kind" == deb ]]; then
  cp "$dpkg_root"/usr/bin/dpkg* "$root/usr/bin/"
  cp "$dpkg_root"/usr/sbin/start-stop-daemon "$root/usr/bin/"
  touch "$root/var/lib/dpkg/status"
  for version in 1.0.0 2.0.0; do
    mkdir -p "$root/pkg/DEBIAN" "$root/pkg/opt/deb"
    printf '%s' "$version" > "$root/pkg/opt/deb/payload"
    cat > "$root/pkg/DEBIAN/control" <<CONTROL
Package: fixture-deb
Version: $version-1
Architecture: amd64
Maintainer: Test <test@example.invalid>
Description: Isolated package fixture
CONTROL
    chroot "$root" /usr/bin/dpkg-deb --build /pkg "/$version.deb"
  done
  chroot "$root" /usr/bin/dpkg -i /1.0.0.deb
else
  cp /usr/bin/{rpm,rpmkeys} "$root/usr/bin/"
  cp -R /usr/lib/rpm/. "$root/usr/lib/rpm/"
  for version in 1.0.0 2.0.0; do
    cat > "$root/fixture.spec" <<SPEC
Name: fixture-rpm
Version: $version
Release: 1
Summary: Isolated package fixture
License: MIT
%description
Isolated package fixture
%install
mkdir -p %{buildroot}/opt/rpm
printf '%s' "$version" > %{buildroot}/opt/rpm/payload
%files
/opt/rpm/payload
SPEC
    rpmbuild -bb --quiet --define "_topdir $root/top" "$root/fixture.spec"
    cp "$root/top/RPMS/x86_64/fixture-rpm-$version-1.x86_64.rpm" "$root/$version.rpm"
  done
  chroot "$root" /usr/bin/rpm -i /1.0.0.rpm
fi
exec chroot "$root" /test "$kind" "/2.0.0.$kind"
