#include <copyfile.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

// Bytes that belong to this file alone, i.e. what deleting it would really give back.
int afuse_private_size(const char *path, uint64_t *out_bytes) {
    if (!path || !out_bytes) {
        return EINVAL;
    }
    struct attrlist al;
    memset(&al, 0, sizeof(al));
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.forkattr = ATTR_CMNEXT_PRIVATESIZE;
    struct {
        uint32_t len;
        off_t size;
    } __attribute__((packed, aligned(4))) buf;
    memset(&buf, 0, sizeof(buf));
    if (getattrlist(path, &al, &buf, sizeof(buf), FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED) != 0) {
        return errno ? errno : -1;
    }
    if (buf.len < sizeof(buf)) {
        return ENOTSUP;
    }
    *out_bytes = buf.size > 0 ? (uint64_t)buf.size : 0;
    return 0;
}

// Files made by cloning share this number until one of them is written to.
int afuse_clone_id(const char *path, uint64_t *out_id) {
    if (!path || !out_id) {
        return EINVAL;
    }
    struct attrlist al;
    memset(&al, 0, sizeof(al));
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.forkattr = ATTR_CMNEXT_CLONEID;
    struct {
        uint32_t len;
        uint64_t id;
    } __attribute__((packed, aligned(4))) buf;
    memset(&buf, 0, sizeof(buf));
    if (getattrlist(path, &al, &buf, sizeof(buf), FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED) != 0) {
        return errno ? errno : -1;
    }
    if (buf.len < sizeof(buf) || buf.id == 0) {
        return ENOTSUP;
    }
    *out_id = buf.id;
    return 0;
}

static int afuse_strip_xattrs(const char *path) {
    ssize_t n = listxattr(path, NULL, 0, XATTR_NOFOLLOW);
    if (n <= 0) {
        return n == 0 ? 0 : errno;
    }
    char *names = malloc((size_t)n);
    if (!names) {
        return ENOMEM;
    }
    n = listxattr(path, names, (size_t)n, XATTR_NOFOLLOW);
    for (char *p = names; n > 0 && p < names + n; p += strlen(p) + 1) {
        (void)removexattr(path, p, XATTR_NOFOLLOW);
    }
    free(names);
    return 0;
}

// Gives dst the same tags, ACL, mode and nanosecond dates as src. File data is untouched.
int afuse_copy_attributes(const char *src, const char *dst) {
    if (!src || !dst) {
        return EINVAL;
    }
    struct stat st;
    if (lstat(src, &st) != 0) {
        return errno ? errno : -1;
    }
    int rc = afuse_strip_xattrs(dst);
    if (rc != 0) {
        return rc;
    }
    if (copyfile(src, dst, NULL, COPYFILE_XATTR | COPYFILE_ACL | COPYFILE_NOFOLLOW) != 0) {
        return errno ? errno : -1;
    }
    if (chmod(dst, st.st_mode & 0777) != 0) {
        return errno ? errno : -1;
    }
    struct attrlist al;
    memset(&al, 0, sizeof(al));
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_CRTIME | ATTR_CMN_MODTIME;
    struct timespec times[2] = {st.st_birthtimespec, st.st_mtimespec};
    if (setattrlist(dst, &al, times, sizeof(times), FSOPT_NOFOLLOW) != 0) {
        return errno ? errno : -1;
    }
    return 0;
}

// Tags macOS itself stamps on files; they say nothing about the user's content and cannot always be copied.
static int afuse_is_system_tag(const char *name) {
    return strcmp(name, "com.apple.provenance") == 0 || strcmp(name, "com.apple.macl") == 0
        || strcmp(name, "com.apple.quarantine") == 0;
}

static int afuse_name_cmp(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int afuse_hash_xattr(const char *path, const char *name, uint64_t *h) {
    for (const char *c = name; *c; c++) {
        *h = (*h ^ (uint8_t)*c) * 1099511628211ULL;
    }
    ssize_t len = getxattr(path, name, NULL, 0, 0, XATTR_NOFOLLOW);
    if (len < 0) {
        return errno;
    }
    uint8_t *val = malloc((size_t)len + 1);
    if (!val) {
        return ENOMEM;
    }
    ssize_t got = getxattr(path, name, val, (size_t)len, 0, XATTR_NOFOLLOW);
    for (ssize_t i = 0; i < got; i++) {
        *h = (*h ^ val[i]) * 1099511628211ULL;
    }
    free(val);
    *h = (*h ^ (uint64_t)len) * 1099511628211ULL;
    return got == len ? 0 : EIO;
}

// Order-independent fingerprint of all extended attributes (Finder tags, resource fork, ...).
int afuse_xattr_fingerprint(const char *path, uint64_t *out_hash) {
    if (!path || !out_hash) {
        return EINVAL;
    }
    *out_hash = 14695981039346656037ULL;
    ssize_t n = listxattr(path, NULL, 0, XATTR_NOFOLLOW);
    if (n <= 0) {
        return n == 0 ? 0 : errno;
    }
    char *names = malloc((size_t)n);
    if (!names) {
        return ENOMEM;
    }
    n = listxattr(path, names, (size_t)n, XATTR_NOFOLLOW);
    size_t count = 0;
    for (char *p = names; n > 0 && p < names + n; p += strlen(p) + 1) {
        count++;
    }
    const char **sorted = calloc(count + 1, sizeof(char *));
    int rc = sorted ? 0 : ENOMEM;
    size_t i = 0;
    for (char *p = names; rc == 0 && n > 0 && p < names + n; p += strlen(p) + 1) {
        sorted[i++] = p;
    }
    if (rc == 0) {
        qsort(sorted, count, sizeof(char *), afuse_name_cmp);
        for (i = 0; rc == 0 && i < count; i++) {
            rc = afuse_is_system_tag(sorted[i]) ? 0 : afuse_hash_xattr(path, sorted[i], out_hash);
        }
    }
    free(sorted);
    free(names);
    return rc;
}
