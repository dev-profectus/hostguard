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
