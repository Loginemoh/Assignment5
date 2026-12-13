
#include "detector.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

#define MAX_READ_SIZE (1024 * 1024)

/* Function 1: Calculate Shannon entropy */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double entropy = 0.0;

    for (int i = 0; i < 256; i++)
    {
        if (freq[i] > 0)
        {
            double p = (double)freq[i] / (double)len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

/* Function 2: Check if a file looks encrypted */

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd < 0)
        return -1;

    struct stat st;

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        close(fd);
        return -1;
    }

    uint8_t *buffer = malloc(MAX_READ_SIZE);

    if (buffer == NULL)
    {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < MAX_READ_SIZE)
    {
        ssize_t n = read(fd, buffer + total,
                         MAX_READ_SIZE - total);

        if (n < 0)
        {
            free(buffer);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    if (total == 0)
    {
        free(buffer);
        return 0;
    }

    double entropy = shannon_entropy(buffer, total);

    free(buffer);

    return (entropy >= threshold) ? 1 : 0;
}

/* Function 3: Scan a directory for suspicious files */

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *dp = opendir(dir);

    if (dp == NULL)
        return 0;

    size_t count = 0;
    struct dirent *entry;

    while (count < max && (entry = readdir(dp)) != NULL)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t dir_len = strlen(dir);
        size_t name_len = strlen(entry->d_name);

        int needs_slash =
            (dir_len > 0 && dir[dir_len - 1] != '/');

        if (dir_len > SIZE_MAX - name_len - 2)
            continue;

        size_t path_len = dir_len + name_len +
                          (needs_slash ? 1 : 0) + 1;

        char *path = malloc(path_len);

        if (path == NULL)
            continue;

        snprintf(path, path_len, "%s%s%s",
                 dir, needs_slash ? "/" : "",
                 entry->d_name);

        struct stat st;

        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        {
            free(path);
            continue;
        }

        if (looks_encrypted(path, threshold) == 1)
        {
            flagged[count++] = path;
        }
        else
        {
            free(path);
        }
    }

    closedir(dp);

    return count;
}
