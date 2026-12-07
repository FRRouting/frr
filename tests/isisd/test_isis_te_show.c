// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IS-IS MPLS-TE: JSON output of "show isis mpls-te database".
 *
 * show_ted() allocates the JSON object as soon as the command ends with
 * "json", before it looks at the requested vertex, edge or subnet. When
 * that argument is invalid or not found, it prints an error message and
 * returns from the middle of the function, without releasing the JSON
 * object.
 *
 * isisd/isis_te.c is included so the static function can be called
 * directly, with a fabricated argv, a vty that only buffers its output
 * and an area whose TED is empty. Each case runs in a child process
 * that returns through exit(), so the leak sanitizer checks it and a
 * leaked JSON object fails only that case.
 */

#include <zebra.h>

#include <sys/wait.h>

#include "buffer.h"
#include "json.h"
#include "vty.h"
#include "lib/printfrr.h"

#include "test_common.h"

#include "isisd/isis_te.c"

enum kind { POSITIVE, NEGATIVE, BOUNDARY, CORNER };
static const char *const kind2str[] = { "positive", "negative", "boundary", "corner" };

/* Child exit code when the case ran through; a leak makes the leak
 * sanitizer fail the exit with its own code instead.
 */
#define EXIT_MATCH 10

struct tcase {
	const char *description;
	enum kind kind;
	/* "vertex", "edge" or "subnet"; NULL shows the whole TED */
	const char *keyword;
	/* the variable token, e.g. "WORD", "A.B.C.D", "A.B.C.D/M" */
	const char *vartype;
	/* the value given for it, or NULL to leave the variable out */
	const char *word;
};

static const struct tcase tcases[] = {
	{ .description = "the whole TED with json is shown",
	  .kind = POSITIVE },
	{ .description = "vertex self with json is shown",
	  .kind = POSITIVE,
	  .keyword = "vertex",
	  .vartype = "WORD", .word = "self" },
	{ .description = "vertex with an unknown name with json does not leak",
	  .kind = NEGATIVE,
	  .keyword = "vertex",
	  .vartype = "WORD", .word = "nosuchvertex" },
	{ .description = "vertex with an unknown system-id with json does not leak",
	  .kind = NEGATIVE,
	  .keyword = "vertex",
	  .vartype = "WORD", .word = "0000.0000.0000" },
	{ .description = "invalid IPv4 edge id with json does not leak",
	  .kind = NEGATIVE,
	  .keyword = "edge",
	  .vartype = "A.B.C.D", .word = "notanaddress" },
	{ .description = "unknown IPv4 edge with json does not leak",
	  .kind = NEGATIVE,
	  .keyword = "edge",
	  .vartype = "A.B.C.D", .word = "10.0.0.1" },
	{ .description = "invalid IPv6 edge id with json does not leak",
	  .kind = NEGATIVE,
	  .keyword = "edge",
	  .vartype = "X:X::X:X", .word = "notanaddress" },
	{ .description = "unknown IPv6 edge with json does not leak",
	  .kind = NEGATIVE,
	  .keyword = "edge",
	  .vartype = "X:X::X:X", .word = "2001:db8::1" },
	{ .description = "invalid IPv4 subnet prefix with json does not leak",
	  .kind = BOUNDARY,
	  .keyword = "subnet",
	  .vartype = "A.B.C.D/M", .word = "notaprefix" },
	{ .description = "unknown IPv4 subnet with json does not leak",
	  .kind = BOUNDARY,
	  .keyword = "subnet",
	  .vartype = "A.B.C.D/M", .word = "10.0.0.0/24" },
	{ .description = "invalid IPv6 subnet prefix with json does not leak",
	  .kind = BOUNDARY,
	  .keyword = "subnet",
	  .vartype = "X:X::X:X/M", .word = "notaprefix" },
	{ .description = "unknown IPv6 subnet with json does not leak",
	  .kind = BOUNDARY,
	  .keyword = "subnet",
	  .vartype = "X:X::X:X/M", .word = "2001:db8::/32" },
	{ .description = "vertex without an id with json is shown",
	  .kind = CORNER,
	  .keyword = "vertex" },
	{ .description = "edge without an id with json is shown",
	  .kind = CORNER,
	  .keyword = "edge" },
	{ .description = "subnet without an id with json is shown",
	  .kind = CORNER,
	  .keyword = "subnet" },
};

/* the argv of "show isis [vrf NAME] mpls-te database ..." with json */
static int make_argv(const struct tcase *tc, struct cmd_token *tokens,
		     size_t max, struct cmd_token **argv)
{
	size_t n = 0;

#define TOK(_text, _arg)                                                        \
	do {                                                                   \
		tokens[n].text = (char *)(_text);                               \
		tokens[n].arg = (char *)(_arg);                                 \
		argv[n] = &tokens[n];                                          \
		n++;                                                           \
		assert(n < max);                                              \
	} while (0)

	TOK("show", "show");
	TOK("isis", "isis");
	TOK("NAME", "default");
	TOK("mpls-te", "mpls-te");
	TOK("database", "database");
	if (tc->keyword)
		TOK(tc->keyword, tc->keyword);
	if (tc->vartype && tc->word)
		TOK(tc->vartype, tc->word);
	TOK("json", "json");

#undef TOK
	return n;
}

static int run_case(const struct tcase *tc)
{
	struct cmd_token tokens[10];
	struct cmd_token *argv[10];
	struct isis_area *area;
	struct isis isis = {};
	struct vty *vty;
	int argc;

	/* the area show_ted() walks: one area with an (empty) MPLS-TE TED */
	area = XCALLOC(MTYPE_TMP, sizeof(struct isis_area));
	area->area_tag = XSTRDUP(MTYPE_TMP, "test");
	isis_area_list_init(&isis.area_list);
	isis_area_list_add_tail(&isis.area_list, area);
	isis_circuit_list_init(&area->circuit_list);
	area->isis = &isis;
	isis_mpls_te_create(area);

	vty = XCALLOC(MTYPE_TMP, sizeof(struct vty));
	vty->obuf = buffer_new(0);

	argc = make_argv(tc, tokens, array_size(tokens), argv);
	show_ted(vty, argv, argc, area, &isis);

	/* release everything but the JSON object, which show_ted() owns */
	isis_mpls_te_term(area);
	isis_area_list_del(&isis.area_list, area);
	XFREE(MTYPE_TMP, area->area_tag);
	XFREE(MTYPE_TMP, area);
	buffer_free(vty->obuf);
	XFREE(MTYPE_TMP, vty);
	return EXIT_MATCH;
}

/* waitpid(), retried if a signal interrupts it */
static int wait_child(pid_t pid, int *status)
{
	int rc;

	do {
		rc = waitpid(pid, status, 0);
	} while (rc < 0 && errno == EINTR);
	return rc;
}

int main(int argc, char **argv)
{
	int failures = 0;

	cmd_hostname_set("test");
	zlog_aux_init("NONE: ", ZLOG_DISABLED);

	printf("IS-IS MPLS-TE TED json tests\n\n");

	for (size_t i = 0; i < array_size(tcases); i++) {
		const struct tcase *tc = &tcases[i];
		char why[256] = "";
		int status;
		pid_t pid;

		fflush(stdout);
		pid = fork();
		if (pid == 0) {
			int rc = run_case(tc);

			fflush(stdout);
			exit(rc);
		}

		if (pid < 0)
			snprintfrr(why, sizeof(why), " (fork failed: %m)");
		else if (wait_child(pid, &status) < 0)
			snprintfrr(why, sizeof(why), " (waitpid failed: %m)");
		else if (WIFSIGNALED(status))
			snprintfrr(why, sizeof(why), " (crashed: signal %d)", WTERMSIG(status));
		else if (WEXITSTATUS(status) == 1)
			snprintfrr(why, sizeof(why), " (leaked, see the sanitizer report above)");
		else if (WEXITSTATUS(status) != EXIT_MATCH)
			snprintfrr(why, sizeof(why), " (abnormal exit %d)", WEXITSTATUS(status));

		printf("[%-8s] %s ... %s%s\n", kind2str[tc->kind], tc->description,
		       why[0] ? "failed" : "OK", why);
		if (why[0])
			failures++;
	}

	printf("\n%d of %zu cases failed\n", failures, array_size(tcases));
	return failures ? 1 : 0;
}
