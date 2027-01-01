// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FRR_TEST_NATIVE_LIFECYCLE_H
#define FRR_TEST_NATIVE_LIFECYCLE_H

struct json_object;

int fsc_test_access(const char *path, int mode);
int fsc_test_run(const char *binary, const char *const argv[], int output);
struct json_object *fsc_test_json_from_file(const char *path);

#endif /* FRR_TEST_NATIVE_LIFECYCLE_H */
