#include "mounts.h"

#include <string.h>

struct field {
    const char *start;
    size_t len;
};

/* Takes what there is until `c` from `rest`, and `c` itself. False if there is no `c`. */
static bool cut(struct field *rest, char c, struct field *field)
{
    const char *stop = rest->len == 0 ? NULL : memchr(rest->start, c, rest->len);

    if (stop == NULL) {
        return false;
    }
    *field = (struct field){rest->start, (size_t)(stop - rest->start)};
    rest->start += field->len + 1;
    rest->len -= field->len + 1;
    return true;
}

static bool is_text(struct field field, const char *text)
{
    return field.len == strlen(text) && memcmp(field.start, text, field.len) == 0;
}

static void read_options(struct field options, struct hg_mount *mount)
{
    bool more = true;

    *mount = (struct hg_mount){.found = true};
    while (more) {
        struct field option;

        more = cut(&options, ',', &option);
        if (!more) {
            option = options;
        }
        mount->noexec = mount->noexec || is_text(option, "noexec");
        mount->nosuid = mount->nosuid || is_text(option, "nosuid");
        mount->nodev = mount->nodev || is_text(option, "nodev");
    }
}

size_t hg_mount_find(const char *text, size_t len, const char *path, struct hg_mount *mount)
{
    struct field rest = {text, len};
    struct field line;
    size_t number = 0;
    size_t bad = 0;

    *mount = (struct hg_mount){0};
    while (cut(&rest, '\n', &line)) {
        struct field source;
        struct field point;
        struct field type;
        struct field options;

        number++;
        /*
         * source point type options 0 0. The kernel writes the blanks of a name as `\040`, and a
         * source can be empty. A path without blanks is written as it is.
         */
        if (!cut(&line, ' ', &source) || !cut(&line, ' ', &point) || !cut(&line, ' ', &type) ||
            !cut(&line, ' ', &options) || point.start[0] != '/' || type.len == 0 ||
            !is_text(line, "0 0")) {
            bad = bad == 0 ? number : bad;
        } else if (is_text(point, path)) {
            read_options(options, mount);
        }
    }
    /* The last line always has its end, and without it, it could be cut. */
    return bad == 0 && rest.len > 0 ? number + 1 : bad;
}
