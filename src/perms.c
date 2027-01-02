#include "perms.h"

#include <string.h>

bool hg_group_id(const char *text, size_t len, const char *name, uint32_t *gid)
{
    const char *line = text;
    const char *end;
    size_t name_len = strlen(name);

    if (len == 0) { /* `text` may be NULL */
        return false;
    }
    end = text + len;
    while (line < end) {
        const char *stop = memchr(line, '\n', (size_t)(end - line));
        const char *cursor;
        uint64_t value = 0;
        size_t digits = 0;

        if (stop == NULL) {
            stop = end;
        }
        /* name:password:gid:members */
        if ((size_t)(stop - line) > name_len && memcmp(line, name, name_len) == 0 &&
            line[name_len] == ':') {
            cursor = memchr(line + name_len + 1, ':', (size_t)(stop - line) - name_len - 1);
            if (cursor != NULL) {
                for (cursor++; cursor < stop && *cursor >= '0' && *cursor <= '9'; cursor++) {
                    value = value * 10 + (uint64_t)(*cursor - '0');
                    digits++;
                    if (value > UINT32_MAX) {
                        return false;
                    }
                }
                if (digits > 0 && (cursor == stop || *cursor == ':')) {
                    *gid = (uint32_t)value;
                    return true;
                }
            }
            return false;
        }
        line = stop < end ? stop + 1 : end;
    }
    return false;
}

bool hg_replaceable(const struct hg_meta *dir, const struct hg_meta *entry)
{
    if (dir->uid != 0) {
        return true;
    }
    /* With the sticky bit, an entry can only be replaced by its owner and the one of `dir`. */
    return (dir->mode & 0022U) != 0 && ((dir->mode & 01000U) == 0 || entry->uid != 0);
}

static void add_problem(struct hg_findings *out, const char *path, const struct hg_meta *meta,
                        const char *problem)
{
    struct hg_buf text = {0};

    hg_buf_str(&text, problem);
    hg_buf_str(&text, " (mode ");
    hg_buf_mode(&text, meta->mode);
    hg_buf_str(&text, ", uid ");
    hg_buf_uint(&text, meta->uid);
    hg_buf_str(&text, ", gid ");
    hg_buf_uint(&text, meta->gid);
    hg_buf_str(&text, ")");
    hg_find_at(out, (struct hg_place){path, 0}, text.data);
    hg_buf_free(&text);
}

void hg_shadow_problems(const char *path, const struct hg_meta *meta, uint32_t shadow_gid,
                        struct hg_findings *out)
{
    if (meta->uid != 0) {
        add_problem(out, path, meta, "not owned by root");
    }
    if ((meta->mode & 0007U) != 0) {
        add_problem(out, path, meta, "open to every user");
    }
    if ((meta->mode & 0020U) != 0) {
        add_problem(out, path, meta, "writable by its group");
    }
    if ((meta->mode & 0040U) != 0 && meta->gid != 0 && meta->gid != shadow_gid) {
        add_problem(out, path, meta, "readable by a group other than root or shadow");
    }
}

void hg_host_key_problems(const char *path, const struct hg_meta *meta, uint32_t keys_gid,
                          struct hg_findings *out)
{
    if (meta->uid != 0) {
        add_problem(out, path, meta, "not owned by root");
    }
    /* Only the worst one, as the mode is in the text. */
    if ((meta->mode & 0007U) != 0) {
        add_problem(out, path, meta, "open to every user");
    } else if ((meta->mode & 0020U) != 0) {
        add_problem(out, path, meta, "writable by its group");
    } else if ((meta->mode & 0040U) != 0 && (keys_gid == 0 || meta->gid != keys_gid)) {
        /* Also for the group of root: sshd then refuses the key. */
        add_problem(out, path, meta, "readable by a group other than ssh_keys");
    } else if ((meta->mode & 0110U) != 0) {
        add_problem(out, path, meta, "executable");
    }
}

void hg_config_problems(const char *path, const struct hg_meta *meta, struct hg_findings *out)
{
    if (meta->uid != 0) {
        add_problem(out, path, meta, "not owned by root");
    }
    if ((meta->mode & 0002U) != 0) {
        add_problem(out, path, meta, "writable by every user");
    }
    if ((meta->mode & 0020U) != 0) {
        add_problem(out, path, meta, "writable by its group");
    }
}

void hg_way_problem(const char *path, const struct hg_meta *dir, struct hg_findings *out)
{
    add_problem(out, path, dir,
                dir->uid != 0 ? "goes through a directory not owned by root"
                              : "goes through a directory that others can write to");
}
