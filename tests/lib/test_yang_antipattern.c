// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Compiled-schema lint for the when + default antipattern.
 *
 * libyang materializes a non-presence container and any default leaves under
 * it before evaluating when, then deletes the subtree when the condition is
 * false. That repeats on every northbound validation. The check runs on the
 * compiled schema so uses-when and deviation modules are visible.
 *
 * A direct child of control-plane-protocol is the protocol dispatch container
 * and is not reported. The allowlist is the remaining non-BGP hits; a separate
 * change owns those models. BGP, including frr-deviations-bgp-datacenter, is
 * not on the list.
 */

#include <zebra.h>

#include <ctype.h>
#include <dirent.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libyang/libyang.h>

#define MOD_NAME_MAX 128
#define MOD_IMPORT_MAX 32
#define MOD_MAX 160
#define HIT_MAX 256
#define YANG_PATH_MAX 2048

struct yang_mod {
	char name[MOD_NAME_MAX];
	char imports[MOD_IMPORT_MAX][MOD_NAME_MAX];
	int nimports;
	bool submodule;
	bool deviation;
};

static struct yang_mod mods[MOD_MAX];
static int nmods;

static char hits[HIT_MAX][YANG_PATH_MAX];
static int nhits;

/*
 * Known compiled paths that still match. gmp, rip, pim, and pathd are outside
 * this BGP change. Drop a path from this list when that model is fixed, and
 * do not add new ones.
 */
static const char *const deferred[] = {
	"/frr-interface:lib/interface/frr-gmp:gmp/address-family/mld-version",
	"/frr-interface:lib/interface/frr-ripd:rip/authentication-scheme/"
	"md5-auth-length",
	"/frr-pathd:pathd/srte/policy/candidate-path/constraints",
	"/frr-routing:routing/control-plane-protocols/control-plane-protocol/"
	"frr-pim:pim/address-family/frr-pim-rp:rp/auto-rp",
	"/frr-routing:routing/control-plane-protocols/control-plane-protocol/"
	"frr-pim:pim/address-family/frr-pim-rp:rp/embedded-rp",
	"/frr-routing:routing/control-plane-protocols/control-plane-protocol/"
	"frr-pim:pim/address-family/send-v6-secondary",
};

static const char *const builtins[] = {
	"ietf-inet-types",
	"ietf-yang-types",
	"ietf-yang-metadata",
	"ietf-yang-library",
	"ietf-datastores",
	"ietf-yang-schema-mount",
};

static void fail_msg(const char *msg)
{
	fprintf(stderr, "%s\n", msg);
	printf("yang_antipattern: failed\n");
	exit(1);
}

static bool same_token(const char *id, size_t len, const char *word)
{
	size_t wlen = strlen(word);

	return len == wlen && strncmp(id, word, len) == 0;
}

static void copy_token(char *dst, size_t dstlen, const char *id, size_t len)
{
	if (len >= dstlen)
		fail_msg("YANG identifier is too long");
	memcpy(dst, id, len);
	dst[len] = '\0';
}

/* Next YANG identifier. Strings and comments are skipped. */
static const char *next_ident(const char **pp, size_t *len)
{
	const char *p = *pp;

	for (;;) {
		if (*p == '\0')
			return NULL;
		if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
			p++;
			continue;
		}
		if (*p == '/' && p[1] == '/') {
			while (*p && *p != '\n')
				p++;
			continue;
		}
		if (*p == '/' && p[1] == '*') {
			p += 2;
			while (*p && !(*p == '*' && p[1] == '/'))
				p++;
			if (*p)
				p += 2;
			continue;
		}
		if (*p == '"' || *p == '\'') {
			char quote = *p++;

			while (*p && *p != quote) {
				if (*p == '\\' && p[1])
					p += 2;
				else
					p++;
			}
			if (*p)
				p++;
			continue;
		}
		if (isalnum((unsigned char)*p) || *p == '_' || *p == '-') {
			const char *start = p;

			while (isalnum((unsigned char)*p) || *p == '_' || *p == '-' ||
			       *p == '.')
				p++;
			*len = (size_t)(p - start);
			*pp = p;
			return start;
		}
		p++;
	}
}

static void scan_file(const char *path)
{
	FILE *fp;
	long sz;
	char *buf;
	const char *p;
	const char *id;
	size_t len;
	struct yang_mod *mod;

	if (nmods >= MOD_MAX)
		fail_msg("too many YANG modules");
	fp = fopen(path, "r");
	if (!fp)
		fail_msg("cannot read a YANG file");
	if (fseek(fp, 0, SEEK_END) != 0 || (sz = ftell(fp)) < 0) {
		fclose(fp);
		fail_msg("cannot size a YANG file");
	}
	if (fseek(fp, 0, SEEK_SET) != 0) {
		fclose(fp);
		fail_msg("cannot rewind a YANG file");
	}
	buf = malloc((size_t)sz + 1);
	if (!buf) {
		fclose(fp);
		fail_msg("out of memory");
	}
	if (fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
		free(buf);
		fclose(fp);
		fail_msg("short read of a YANG file");
	}
	fclose(fp);
	buf[sz] = '\0';

	mod = &mods[nmods];
	memset(mod, 0, sizeof(*mod));
	p = buf;
	while ((id = next_ident(&p, &len)) != NULL) {
		if (same_token(id, len, "module") || same_token(id, len, "submodule")) {
			bool sub = same_token(id, len, "submodule");

			id = next_ident(&p, &len);
			if (!id)
				fail_msg("YANG module statement has no name");
			if (mod->name[0] == '\0') {
				copy_token(mod->name, sizeof(mod->name), id, len);
				mod->submodule = sub;
			}
			continue;
		}
		if (!same_token(id, len, "import"))
			continue;
		id = next_ident(&p, &len);
		if (!id)
			fail_msg("YANG import has no name");
		if (mod->nimports >= MOD_IMPORT_MAX)
			fail_msg("too many YANG imports");
		copy_token(mod->imports[mod->nimports], MOD_NAME_MAX, id, len);
		mod->nimports++;
	}
	free(buf);
	if (mod->name[0] == '\0')
		fail_msg("YANG file has no module name");
	mod->deviation = strstr(mod->name, "deviation") != NULL;
	nmods++;
}

static void scan_dir(const char *dirpath)
{
	DIR *dir;
	struct dirent *ent;

	dir = opendir(dirpath);
	if (!dir)
		fail_msg("cannot open the YANG directory");
	while ((ent = readdir(dir)) != NULL) {
		size_t nlen = strlen(ent->d_name);
		char path[PATH_MAX];

		if (nlen < 6 || strcmp(ent->d_name + nlen - 5, ".yang") != 0)
			continue;
		if (snprintf(path, sizeof(path), "%s/%s", dirpath, ent->d_name) >=
		    (int)sizeof(path))
			fail_msg("YANG path is too long");
		scan_file(path);
	}
	closedir(dir);
}

static bool is_builtin(const char *name)
{
	size_t i;

	for (i = 0; i < array_size(builtins); i++) {
		if (strcmp(name, builtins[i]) == 0)
			return true;
	}
	return false;
}

static bool module_known(const char *name)
{
	int i;

	for (i = 0; i < nmods; i++) {
		if (!mods[i].submodule && strcmp(mods[i].name, name) == 0)
			return true;
	}
	return false;
}

/* A failed ly_ctx_load_module() poisons a context that defers compile. */
static bool deviation_loadable(const struct yang_mod *mod)
{
	int i;

	for (i = 0; i < mod->nimports; i++) {
		if (is_builtin(mod->imports[i]))
			continue;
		if (!module_known(mod->imports[i]))
			return false;
	}
	return true;
}

static bool has_when(const struct lysc_node *snode)
{
	struct lysc_when **when = lysc_node_when(snode);

	return when && LY_ARRAY_COUNT(when) > 0;
}

static bool has_own_default(const struct lysc_node *snode)
{
	return (snode->nodetype & (LYS_LEAF | LYS_LEAFLIST)) &&
	       (snode->flags & LYS_SET_DFLT);
}

static bool default_descendant(const struct lysc_node *snode)
{
	const struct lysc_node *child;

	for (child = lysc_node_child(snode); child; child = child->next) {
		if (has_own_default(child))
			return true;
		if (default_descendant(child))
			return true;
	}
	return false;
}

static bool protocol_dispatch(const struct lysc_node *snode)
{
	return snode->parent && snode->parent->name &&
	       strcmp(snode->parent->name, "control-plane-protocol") == 0;
}

static void add_hit(const struct lysc_node *snode)
{
	char *path;

	if (nhits >= HIT_MAX)
		fail_msg("too many schema hits");
	path = lysc_path(snode, LYSC_PATH_LOG, hits[nhits], sizeof(hits[nhits]));
	if (!path || strlen(hits[nhits]) >= sizeof(hits[nhits]) - 1)
		fail_msg("schema path does not fit");
	nhits++;
}

static void consider(const struct lysc_node *snode)
{
	if ((snode->nodetype & (LYS_LEAF | LYS_LEAFLIST)) && has_when(snode) &&
	    has_own_default(snode)) {
		add_hit(snode);
		return;
	}
	if (snode->nodetype != LYS_CONTAINER || (snode->flags & LYS_PRESENCE))
		return;
	if (!has_when(snode) || protocol_dispatch(snode))
		return;
	if (default_descendant(snode))
		add_hit(snode);
}

static void walk(const struct lysc_node *node)
{
	const struct lysc_node_action *act;
	const struct lysc_node_notif *notif;

	for (; node; node = node->next) {
		consider(node);
		walk(lysc_node_child(node));
		act = lysc_node_actions(node);
		if (act)
			walk(&act->node);
		notif = lysc_node_notifs(node);
		if (notif)
			walk(&notif->node);
	}
}

static bool listed(const char *path)
{
	size_t i;

	for (i = 0; i < array_size(deferred); i++) {
		if (strcmp(path, deferred[i]) == 0)
			return true;
	}
	return false;
}

static bool found(const char *path)
{
	int i;

	for (i = 0; i < nhits; i++) {
		if (strcmp(hits[i], path) == 0)
			return true;
	}
	return false;
}

static void load_module(struct ly_ctx *ctx, const char *name)
{
	const char *features[] = { "*", NULL };

	if (!ly_ctx_load_module(ctx, name, NULL, features)) {
		fprintf(stderr, "failed to load %s: %s\n", name, ly_errmsg(ctx));
		fail_msg("YANG module did not load");
	}
}

int main(int argc, char **argv)
{
	char ietf_dir[PATH_MAX];
	char search[PATH_MAX * 2];
	struct ly_ctx *ctx = NULL;
	uint32_t idx = 0;
	const struct lys_module *mod;
	int i;
	int bad = 0;
	unsigned int options;

	(void)argc;
	(void)argv;

#ifndef YANG_SRCDIR
#error YANG_SRCDIR must point at the source yang directory
#endif
	ly_log_level(LY_LLERR);
	if (snprintf(ietf_dir, sizeof(ietf_dir), "%s/ietf", YANG_SRCDIR) >=
	    (int)sizeof(ietf_dir))
		fail_msg("YANG directory path is too long");
	scan_dir(YANG_SRCDIR);
	scan_dir(ietf_dir);

	if (snprintf(search, sizeof(search), "%s:%s", YANG_SRCDIR, ietf_dir) >=
	    (int)sizeof(search))
		fail_msg("YANG search path is too long");
	options = LY_CTX_NO_YANGLIBRARY | LY_CTX_DISABLE_SEARCHDIR_CWD |
		  LY_CTX_EXPLICIT_COMPILE;
	if (ly_ctx_new(search, options, &ctx) != LY_SUCCESS || !ctx)
		fail_msg("cannot create a libyang context");

	for (i = 0; i < nmods; i++) {
		if (mods[i].submodule || mods[i].deviation)
			continue;
		load_module(ctx, mods[i].name);
	}
	for (i = 0; i < nmods; i++) {
		if (mods[i].submodule || !mods[i].deviation)
			continue;
		if (!deviation_loadable(&mods[i])) {
			fprintf(stderr, "skip %s: target module is not in this tree\n",
				mods[i].name);
			continue;
		}
		load_module(ctx, mods[i].name);
	}
	if (ly_ctx_compile(ctx) != LY_SUCCESS) {
		fprintf(stderr, "compile failed: %s\n", ly_errmsg(ctx));
		fail_msg("YANG schema did not compile");
	}

	while ((mod = ly_ctx_get_module_iter(ctx, &idx)) != NULL) {
		if (!mod->implemented || !mod->compiled)
			continue;
		walk(mod->compiled->data);
		if (mod->compiled->rpcs)
			walk(&mod->compiled->rpcs->node);
		if (mod->compiled->notifs)
			walk(&mod->compiled->notifs->node);
	}

	for (i = 0; i < nhits; i++) {
		if (listed(hits[i]))
			continue;
		fprintf(stderr, "unexpected: %s\n", hits[i]);
		bad++;
	}
	for (i = 0; i < (int)array_size(deferred); i++) {
		if (found(deferred[i]))
			continue;
		fprintf(stderr, "missing allowlist path: %s\n", deferred[i]);
		bad++;
	}
	ly_ctx_destroy(ctx);
	if (bad) {
		printf("yang_antipattern: failed\n");
		return 1;
	}
	printf("yang_antipattern: OK\n");
	return 0;
}
