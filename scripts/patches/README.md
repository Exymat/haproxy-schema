# Keyword dump patches

HAProxy gained `-dK` in 2.6. These patches add it to **2.4** and **2.5** so their
keyword inventory comes from the real binary, like every other version. They are
only used to generate `dkall-2.4.txt` and `dkall-2.5.txt`.

Each patch applies to the tag pinned in `haproxy-releases.json`:

```bash
cd /path/to/haproxy-2.4
patch -p1 < /path/to/haproxy-schema/scripts/patches/haproxy-2.4-dk.patch
/path/to/haproxy-schema/scripts/build-haproxy.sh 2.4 "$PWD"
/path/to/haproxy-schema/scripts/generate-dkall.sh 2.4
```

The patches modify HAProxy source files and keep the licenses of those files.
