/* SPDX-License-Identifier: GPL-2.0 */
#ifndef LINUX_MM_INLINE_H
#define LINUX_MM_INLINE_H

#include <linux/huge_mm.h>
#include <linux/swap.h>
#include <linux/string.h>
#ifndef __GENKSYMS__
#define PROTECT_TRACE_INCLUDE_PATH
#include <trace/hooks/mm.h>
#endif

/* Simple one-to-one mappings for folio compat */
#define folio page
#define folio_zonenum page_zonenum
#define folio_nr_pages thp_nr_pages
#define lru_to_folio lru_to_page
#define folio_evictable page_evictable
#define folio_nid page_to_nid
#define folio_pgdat page_pgdat
#define folio_memcg page_memcg
#define folio_memcg_check page_memcg_check
#define folio_matches_lruvec page_matches_lruvec
#define folio_lruvec_lock_irq lock_page_lruvec_irq
#define folio_lruvec_lock_irqsave lock_page_lruvec_irqsave
#define folio_lruvec_relock_irq relock_page_lruvec_irq
#define folio_lruvec_relock_irqsave relock_page_lruvec_irqrestore
#define lru_gen_folio lru_gen_struct
#define folio_mark_dirty set_page_dirty
#define folio_activate activate_page
#define folio_try_get get_page_unless_zero
#define folio_put put_page
#define folio_putback_lru putback_lru_page
#define folio_mapped page_mapped
#define VM_BUG_ON_FOLIO VM_BUG_ON_PAGE
#define VM_WARN_ON_ONCE_FOLIO VM_WARN_ON_ONCE_PAGE
#define folio_flags(folio, n) (&(folio)->flags)
#define const_folio_flags(folio, n) (&(folio)->flags)

/*
 * Meta macros to generate folio compat wrappers. Using the C preprocessor
 * we can batch create the PageFoo / ClearPageFoo / SetPageFoo mappings.
 */
#define FOLIO_COMPAT_TEST(name, page_op) \
	static inline bool folio_test_##name(struct folio *folio) \
	{ return page_op((struct page *)folio); }
#define FOLIO_COMPAT_SET(name, page_op) \
	static inline void folio_set_##name(struct folio *folio) \
	{ page_op((struct page *)folio); }
#define FOLIO_COMPAT_CLEAR(name, page_op) \
	static inline void folio_clear_##name(struct folio *folio) \
	{ page_op((struct page *)folio); }
#define FOLIO_COMPAT_TEST_CLEAR(name, page_op) \
	static inline bool folio_test_clear_##name(struct folio *folio) \
	{ return page_op((struct page *)folio); }

FOLIO_COMPAT_TEST(lru, PageLRU)
FOLIO_COMPAT_TEST(active, PageActive)
FOLIO_COMPAT_TEST(unevictable, PageUnevictable)
FOLIO_COMPAT_TEST(swapbacked, PageSwapBacked)
FOLIO_COMPAT_TEST(referenced, PageReferenced)
FOLIO_COMPAT_TEST(workingset, PageWorkingset)
FOLIO_COMPAT_TEST(swapcache, PageSwapCache)
FOLIO_COMPAT_TEST(reclaim, PageReclaim)
FOLIO_COMPAT_TEST(dirty, PageDirty)
FOLIO_COMPAT_TEST(writeback, PageWriteback)
FOLIO_COMPAT_TEST(mlocked, PageMlocked)
FOLIO_COMPAT_TEST(locked, PageLocked)
FOLIO_COMPAT_TEST(anon, PageAnon)

FOLIO_COMPAT_SET(active, SetPageActive)
FOLIO_COMPAT_SET(referenced, SetPageReferenced)
FOLIO_COMPAT_SET(swapbacked, SetPageSwapBacked)
FOLIO_COMPAT_SET(workingset, SetPageWorkingset)
FOLIO_COMPAT_SET(unevictable, SetPageUnevictable)
FOLIO_COMPAT_SET(lru, SetPageLRU)

FOLIO_COMPAT_CLEAR(active, ClearPageActive)
FOLIO_COMPAT_CLEAR(referenced, ClearPageReferenced)
FOLIO_COMPAT_CLEAR(workingset, ClearPageWorkingset)
FOLIO_COMPAT_CLEAR(swapbacked, ClearPageSwapBacked)
FOLIO_COMPAT_CLEAR(reclaim, ClearPageReclaim)
FOLIO_COMPAT_CLEAR(lru, ClearPageLRU)

FOLIO_COMPAT_TEST_CLEAR(referenced, TestClearPageReferenced)
FOLIO_COMPAT_TEST_CLEAR(lru, TestClearPageLRU)

#undef FOLIO_COMPAT_TEST
#undef FOLIO_COMPAT_SET
#undef FOLIO_COMPAT_CLEAR
#undef FOLIO_COMPAT_TEST_CLEAR

/*
 * A folio is always the head page.  Resolve tail pages here instead of
 * assuming callers already pass a head page; several converted PF_HEAD
 * call sites (GUP, smaps, bio, DAMON) can observe tail pages.
 */
#define page_folio(page) compound_head(page)
#define folio_page(folio) folio
static inline struct lruvec *folio_lruvec(struct folio *folio)
{
	return mem_cgroup_lruvec(folio_memcg(folio), folio_pgdat(folio));
}

/* Internal helpers still used by __folio_clear_lru_flags() */
#define __folio_clear_lru(folio)	__ClearPageLRU((struct page *)(folio))
#define __folio_clear_active(folio)	__ClearPageActive((struct page *)(folio))
#define __folio_clear_unevictable(folio) __ClearPageUnevictable((struct page *)(folio))

/**
 * folio_is_file_lru - Should the folio be on a file LRU or anon LRU?
 * @folio: The folio to test.
 *
 * We would like to get this info without a page flag, but the state
 * needs to survive until the folio is last deleted from the LRU, which
 * could be as far down as __page_cache_release.
 *
 * Return: An integer (not a boolean!) used to sort a folio onto the
 * right LRU list and to account folios correctly.
 * 1 if @folio is a regular filesystem backed page cache folio
 * or a lazily freed anonymous folio (e.g. via MADV_FREE).
 * 0 if @folio is a normal anonymous folio, a tmpfs folio or otherwise
 * ram or swap backed folio.
 */
static inline int folio_is_file_lru(struct folio *folio)
{
	return !folio_test_swapbacked(folio);
}
#define page_is_file_lru folio_is_file_lru

/**
 * folio_flags_is_file_lru - Should the folio be on a file LRU or anon LRU?
 * @flags: The folio's flags.
 *
 * Just like folio_is_file_lru but take the folio flags directly instead.
 */
static inline int folio_flags_is_file_lru(const unsigned long *flags)
{
	return !test_bit(PG_swapbacked, flags);
}

static __always_inline void __update_lru_size(struct lruvec *lruvec,
				enum lru_list lru, enum zone_type zid,
				long nr_pages)
{
	struct pglist_data *pgdat = lruvec_pgdat(lruvec);

	WARN_ON_ONCE(nr_pages != (int)nr_pages);

	mod_lruvec_state(lruvec, NR_LRU_BASE + lru, nr_pages);
	mod_zone_page_state(&pgdat->node_zones[zid],
			    NR_ZONE_LRU_BASE + lru, nr_pages);
}

static __always_inline void update_lru_size(struct lruvec *lruvec,
				enum lru_list lru, enum zone_type zid,
				long nr_pages)
{
	__update_lru_size(lruvec, lru, zid, nr_pages);
#ifdef CONFIG_MEMCG
	mem_cgroup_update_lru_size(lruvec, lru, zid, nr_pages);
#endif
}

/**
 * __folio_clear_lru_flags - Clear page lru flags before releasing a page.
 * @folio: The folio that was on lru and now has a zero reference.
 */
static __always_inline void __folio_clear_lru_flags(struct folio *folio)
{
	VM_BUG_ON_FOLIO(!folio_test_lru(folio), folio);

	__folio_clear_lru(folio);

	/* this shouldn't happen, so leave the flags to bad_page() */
	if (folio_test_active(folio) && folio_test_unevictable(folio))
		return;

	__folio_clear_active(folio);
	__folio_clear_unevictable(folio);
}
#define __clear_page_lru_flags __folio_clear_lru_flags

/**
 * folio_lru_list - Which LRU list should a folio be on?
 * @folio: The folio to test.
 *
 * Return: The LRU list a folio should be on, as an index
 * into the array of LRU lists.
 */
static __always_inline enum lru_list folio_lru_list(struct folio *folio)
{
	enum lru_list lru;

	VM_BUG_ON_FOLIO(folio_test_active(folio) && folio_test_unevictable(folio), folio);

	if (folio_test_unevictable(folio))
		return LRU_UNEVICTABLE;

	lru = folio_is_file_lru(folio) ? LRU_INACTIVE_FILE : LRU_INACTIVE_ANON;
	if (folio_test_active(folio))
		lru += LRU_ACTIVE;

	return lru;
}
#define page_lru folio_lru_list

/**
 * lru_get_refs_flags - Return LRU referenced / access count from folio flags.
 * @flags: folio flags
 */
static inline int lru_get_refs_flags(unsigned long flags)
{
	int refs;

	/* Return the total number of accesses. See the comment above MAX_NR_TIERS. */
	refs = (flags & BIT(PG_referenced)) ? BIT(0) : 0;
	refs += (flags & BIT(PG_workingset)) ? BIT(1) : 0;
	refs += ((flags & LRU_REFS_MASK) >> LRU_REFS_PGOFF) << 2;
	return refs;
}

/**
 * lru_set_refs_flags - Set the LRU referenced / access count to specified folio flags.
 * @flags: pointer to the folio flags
 * @refs: referenced / access count number, between 0 and LRU_REFS_MAX, inclusive.
 */
static inline void lru_set_refs_flags(unsigned long *flags, unsigned int refs)
{
	VM_WARN_ON_ONCE(refs > LRU_REFS_MAX);
	BUILD_BUG_ON((LRU_REFS_MAX >> 2) > (BIT(LRU_REFS_WIDTH) - 1));

	*flags &= ~LRU_REFS_FLAGS;
	if (refs & BIT(0))
		*flags |= BIT(PG_referenced);
	if (refs & BIT(1))
		*flags |= BIT(PG_workingset);
	if (LRU_REFS_WIDTH)
		*flags |= (((unsigned long)refs) >> 2) << LRU_REFS_PGOFF;
}

static inline int folio_lru_refs(const struct folio *folio)
{
	return lru_get_refs_flags(READ_ONCE(*const_folio_flags(folio, 0)));
}

static inline void __folio_set_lru_refs(struct folio *folio, unsigned int refs)
{
	unsigned long new_flags, old_flags = READ_ONCE(*folio_flags(folio, 0));

	do {
		new_flags = old_flags;
		lru_set_refs_flags(&new_flags, refs);
	} while (!try_cmpxchg(folio_flags(folio, 0), &old_flags, new_flags));
}

/**
 * folio_is_referenced - Tell if a folio was accessed before.
 * @folio: the folio.
 *
 * This helper currently only works as intended for MGLRU, as it checks
 * all LRU_REFS_FLAGS. It might be fine for non-MGLRU to replace
 * folio_test_referenced in some cases but the user should be careful.
 *
 * Returns: true if the folio's LRU referenced / accessd count > 0.
 */
static inline bool folio_is_referenced(const struct folio *folio)
{
	return folio_lru_refs(folio) >= LRU_REFS_REFERENCED;
}

/**
 * folio_mark_referenced - Mark a folio as referenced.
 * @folio: the folio.
 *
 * Ensures the folio's LRU referenced count is at least
 * LRU_REFS_REFERENCED. Won't do anything if the count is already larger
 * than that. This helper currently only works as intended for MGLRU.
 * Not a drop-in replacement, but should be fine for non-MGLRU to replace
 * folio_set_referenced with this after audit.
 */
static inline void folio_mark_referenced(struct folio *folio)
{
	unsigned long new_flags, old_flags = READ_ONCE(*folio_flags(folio, 0));

	do {
		new_flags = old_flags;
		if (lru_get_refs_flags(new_flags) >= LRU_REFS_REFERENCED)
			return;
		lru_set_refs_flags(&new_flags, LRU_REFS_REFERENCED);
	} while (!try_cmpxchg(folio_flags(folio, 0), &old_flags, new_flags));
}

/**
 * __folio_init_referenced - Force init a folio as referenced non-atomicly.
 * @folio: the folio.
 *
 * Force set a folio's LRU referenced count to LRU_REFS_REFERENCED non-atomicly.
 * Can be used to replace __folio_set_referenced safely.
 */
static inline void __folio_init_referenced(struct folio *folio)
{
	lru_set_refs_flags(folio_flags(folio, 0), LRU_REFS_REFERENCED);
}

/**
 * folio_mark_referenced_by_bit - Mark a folio as referenced by bit.
 * @folio: the folio.
 *
 * non-MGLRU may want to make use of the lowest LRU referenced count bit
 * explicitly as a referenced mark.
 */
static inline void folio_mark_referenced_by_bit(struct folio *folio)
{
	set_bit(PG_referenced, folio_flags(folio, 0));
}

/**
 * folio_clear_referenced_by_bit - Clear the referenced bit of a folio.
 * @folio: the folio.
 */
static inline void folio_clear_referenced_by_bit(struct folio *folio)
{
	clear_bit(PG_referenced, folio_flags(folio, 0));
}

/**
 * folio_test_clear_referenced_by_bit - Test and clear the referenced bit
 * @folio: the folio.
 */
static inline bool folio_test_clear_referenced_by_bit(struct folio *folio)
{
	return test_and_clear_bit(PG_referenced, folio_flags(folio, 0));
}

/**
 * folio_is_referenced_by_bit - Test if the referenced bit of a folio is set.
 * @folio: the folio.
 */
static inline bool folio_is_referenced_by_bit(const struct folio *folio)
{
	return test_bit(PG_referenced, const_folio_flags(folio, 0));
}

/**
 * folio_is_workingset - Tell if a folio is part of the workingset.
 * @folio: the folio.
 *
 * Can be used to replace folio_test_workingset safely. For MGLRU the LRU
 * referenced count tells if a folio is a workingset as intended. For non-MGLRU,
 * the check below only holds true if the PG_workingset bit is set.
 */
static inline bool folio_is_workingset(const struct folio *folio)
{
	return folio_lru_refs(folio) >= LRU_REFS_WORKINGSET;
}

/**
 * folio_mark_workingset_by_bit - Set the workingset bit of a folio.
 * @folio: the folio.
 */
static inline void folio_mark_workingset_by_bit(struct folio *folio)
{
	set_bit(PG_workingset, folio_flags(folio, 0));
}

static inline void folio_migrate_refs(struct folio *new, struct folio *old)
{
	VM_WARN_ON_ONCE_FOLIO(folio_test_lru(old), old);
	VM_WARN_ON_ONCE_FOLIO(folio_test_lru(new), new);
	__folio_set_lru_refs(new, folio_lru_refs(old));
}

#ifdef CONFIG_LRU_GEN
void folio_inc_lru_refs(struct folio *folio, bool is_fault, bool is_exec);
bool folio_reset_lru_refs(struct folio *folio);
#else
static inline void folio_inc_lru_refs(struct folio *folio, bool is_fault, bool is_exec)
{
	/* Should not be called with !CONFIG_LRU_GEN */
	WARN_ON_ONCE(1);
}

static inline bool folio_reset_lru_refs(struct folio *folio)
{
	return false;
}
#endif

#ifdef CONFIG_LRU_GEN

static inline bool lru_gen_switching(void)
{
	return false;
}

static inline bool lru_gen_enabled(void)
{
	return true;
}

static inline bool lru_gen_in_fault(void)
{
	return current->in_lru_fault;
}

static inline int lru_gen_from_seq(unsigned long seq)
{
	return seq % MAX_NR_GENS;
}

static inline int lru_hist_from_seq(unsigned long seq)
{
	return seq % NR_HIST_GENS;
}

static inline int lru_tier_from_refs(unsigned int refs)
{
	BUILD_BUG_ON(fls(LRU_REFS_MAX - 1) > MAX_NR_TIERS - 1);
	VM_WARN_ON_ONCE(refs > LRU_REFS_MAX);
	if (refs < LRU_REFS_WORKINGSET)
		return 0;
	return fls(refs - 1);
}

/**
 * lru_get_gen_flags - Return the LRU generation number from folio flags.
 * @flags: folio flags
 *
 * Returns: A number between 0 and LRU_GEN_MAX, inclusive. Returns -1 if the
 * flags indicate the folio is off the list (e.g., isolated).
 */
static inline int lru_get_gen_flags(unsigned long flags)
{
	int gen = ((flags & LRU_GEN_MASK) >> LRU_GEN_PGOFF);

	gen -= 1;
	VM_WARN_ON_ONCE(gen != -1 && gen > LRU_GEN_MAX);
	return gen;
}

/**
 * lru_set_gen_flags - Set the LRU generation number to specified folio flags.
 * @flags: pointer to the folio flags
 * @gen: generation number, between 0 and LRU_GEN_MAX, inclusive.
 */
static inline void lru_set_gen_flags(unsigned long *flags, int gen)
{
	BUILD_BUG_ON((LRU_GEN_MAX + 1) != MAX_NR_GENS);
	VM_WARN_ON_ONCE(gen > LRU_GEN_MAX || gen < 0);
	*flags &= ~LRU_GEN_MASK;
	*flags |= (gen + 1UL) << LRU_GEN_PGOFF;
}

static inline int folio_lru_gen(const struct folio *folio)
{
	return lru_get_gen_flags(READ_ONCE(*const_folio_flags(folio, 0)));
}

static inline bool lru_gen_at_tail(struct lruvec *lruvec, int type, int gen)
{
	unsigned long min_seq = READ_ONCE(lruvec->lrugen.min_seq[type]);

	/*
	 * Consider a folio is at the tail of its LRU when it is within
	 * MIN_NR_GENS of the oldest generation of its own type
	 */
	BUILD_BUG_ON(MIN_NR_GENS != 2);
	return gen == lru_gen_from_seq(min_seq) ||
	       gen == lru_gen_from_seq(min_seq + 1);
}

static inline bool lru_refs_is_active(unsigned int refs)
{
	VM_WARN_ON_ONCE(refs > LRU_REFS_MAX);
	return refs >= LRU_REFS_ACTIVATED;
}

static inline void lru_gen_update_size(struct lruvec *lruvec, int type,
				       struct folio *folio, int old_gen, int new_gen)
{
	int zone = folio_zonenum(folio);
	int delta = folio_nr_pages(folio);
	struct lru_gen_folio *lrugen = &lruvec->lrugen;

	VM_WARN_ON_ONCE(old_gen != -1 && old_gen >= MAX_NR_GENS);
	VM_WARN_ON_ONCE(new_gen != -1 && new_gen >= MAX_NR_GENS);
	VM_WARN_ON_ONCE(old_gen == -1 && new_gen == -1);

	if (old_gen >= 0)
		atomic_long_sub(delta, (atomic_long_t *)&lrugen->nr_pages[old_gen][type][zone]);
	if (new_gen >= 0)
		atomic_long_add(delta, (atomic_long_t *)&lrugen->nr_pages[new_gen][type][zone]);
}

static inline unsigned long lru_gen_folio_seq(const struct lruvec *lruvec,
					      struct folio *folio,
					      bool reclaiming)
{
	int gen;
	int refs = folio_lru_refs(folio);
	int type = folio_is_file_lru(folio);
	const struct lru_gen_folio *lrugen = &lruvec->lrugen;

	/*
	 * +------------------------------------------+------------------------------------------+
	 * |     Accessed through page tables and     |     Accessed through file descriptors    |
	 * | promoted by folio_inc_lru_refs_walk()    | protected by folio_inc_lru_refs/inc_gen  |
	 * +------------------------------------------+------------------------------------------+
	 * | PG_active (set at isolation or refault)  |                                          |
	 * +--------------------+---------------------+--------------------+---------------------+
	 * |     LRU_REFS_MAX   | LRU_REFS_WORKINGSET |    LRU_REFS_MAX    | LRU_REFS_WORKINGSET |
	 * +------------------------------------------+------------------------------------------+
	 * |<-------------- MIN_NR_GENS ------------->|                                          |
	 * |<----------------------------------- MAX_NR_GENS ----------------------------------->|
	 */
	if (folio_test_active(folio))
		gen = MIN_NR_GENS - (refs >= LRU_REFS_WORKINGSET);
	else if (reclaiming)
		gen = MAX_NR_GENS;
	/*
	 * Swap backed folios without a swap slot are costly to evict and
	 * often freed by their owner before reclaim gets to them.
	 */
	else if ((!folio_is_file_lru(folio) && !folio_test_swapcache(folio)) ||
		 (folio_test_reclaim(folio) &&
		  (folio_test_dirty(folio) || folio_test_writeback(folio))))
		gen = MIN_NR_GENS;
	else
		gen = MAX_NR_GENS - (refs >= LRU_REFS_WORKINGSET);

	return max(READ_ONCE(lrugen->max_seq) - gen + 1, READ_ONCE(lrugen->min_seq[type]));
}

static inline bool lru_gen_add_folio(struct lruvec *lruvec, struct folio *folio, bool reclaiming)
{
	unsigned long seq;
	unsigned long flags;
	int gen, refs;
	int type = folio_is_file_lru(folio);
	int zone = folio_zonenum(folio);
	int delta = folio_nr_pages(folio);
	enum lru_list lru = type * LRU_INACTIVE_FILE;
	struct lru_gen_folio *lrugen = &lruvec->lrugen;

	VM_WARN_ON_ONCE_FOLIO(folio_lru_gen(folio) != -1, folio);

	if (folio_test_unevictable(folio) || !lrugen->enabled)
		return false;

	seq = lru_gen_folio_seq(lruvec, folio, reclaiming);
	gen = lru_gen_from_seq(seq);
	flags = (gen + 1UL) << LRU_GEN_PGOFF;
	/* see the comment on MIN_NR_GENS about PG_active */
	flags = set_mask_bits(folio_flags(folio, 0), LRU_GEN_MASK | BIT(PG_active), flags);
	/* use the refs from the atomic snapshot to avoid raced update */
	refs = lru_get_refs_flags(flags);

	lru_gen_update_size(lruvec, type, folio, -1, gen);
	if (lru_refs_is_active(refs))
		lru += LRU_ACTIVE;
	__update_lru_size(lruvec, lru, zone, delta);

	/* for rotate_reclaimable_page() / folio_rotate_reclaimable() */
	if (reclaiming)
		list_add_tail(&folio->lru, &lrugen->lists[gen][type][zone]);
	else
		list_add(&folio->lru, &lrugen->lists[gen][type][zone]);

	return true;
}

static inline bool lru_gen_del_folio(struct lruvec *lruvec, struct folio *folio, bool reclaiming)
{
	unsigned long flags;
	int gen, refs;
	int type = folio_is_file_lru(folio);
	int zone = folio_zonenum(folio);
	int delta = folio_nr_pages(folio);
	enum lru_list lru = type * LRU_INACTIVE_FILE;
	unsigned long max_seq = READ_ONCE(lruvec->lrugen.max_seq);

	flags = set_mask_bits(folio_flags(folio, 0), LRU_GEN_MASK, 0);
	gen = lru_get_gen_flags(flags);
	refs = lru_get_refs_flags(flags);
	if (gen < 0)
		return false;

	VM_WARN_ON_ONCE_FOLIO(folio_test_active(folio), folio);
	VM_WARN_ON_ONCE_FOLIO(folio_test_unevictable(folio), folio);

	/*
	 * See the comment in lru_gen_folio_seq.  For migration, compaction,
	 * or any other isolation of a hot folio, try best to retain its gen
	 * info. Ideally we would keep the full gen info.
	 */
	if (!reclaiming && ((max_seq - gen) % MAX_NR_GENS) < MIN_NR_GENS)
		folio_set_active(folio);

	lru_gen_update_size(lruvec, type, folio, gen, -1);
	if (lru_refs_is_active(refs))
		lru += LRU_ACTIVE;
	__update_lru_size(lruvec, lru, zone, -delta);
	list_del(&folio->lru);

	return true;
}
#else /* !CONFIG_LRU_GEN */

static inline bool lru_gen_enabled(void)
{
	return false;
}

static inline bool lru_gen_switching(void)
{
	return false;
}

static inline bool lru_gen_in_fault(void)
{
	return false;
}

static inline bool lru_gen_add_folio(struct lruvec *lruvec, struct folio *folio, bool reclaiming)
{
	return false;
}

static inline bool lru_gen_del_folio(struct lruvec *lruvec, struct folio *folio, bool reclaiming)
{
	return false;
}

#endif /* CONFIG_LRU_GEN */

static __always_inline void add_page_to_lru_list(struct page *page,
				struct lruvec *lruvec)
{
	enum lru_list lru = page_lru(page);
	bool skip = false;

	trace_android_vh_lruvec_add_folio(lruvec, page, lru, false, &skip);
	if (skip)
		return;

	if (lru_gen_add_folio(lruvec, page, false))
		return;

	trace_android_vh_add_page_to_lrulist(page, false, lru);
	update_lru_size(lruvec, lru, page_zonenum(page), thp_nr_pages(page));
	list_add(&page->lru, &lruvec->lists[lru]);
}

static __always_inline void add_page_to_lru_list_tail(struct page *page,
				struct lruvec *lruvec)
{
	enum lru_list lru = page_lru(page);
	bool skip = false;

	trace_android_vh_lruvec_add_folio(lruvec, page, lru, true, &skip);
	if (skip)
		return;

	if (lru_gen_add_folio(lruvec, page, true))
		return;

	trace_android_vh_add_page_to_lrulist(page, false, page_lru(page));
	update_lru_size(lruvec, lru, page_zonenum(page), thp_nr_pages(page));
	list_add_tail(&page->lru, &lruvec->lists[lru]);
}

static __always_inline void del_page_from_lru_list(struct page *page,
				struct lruvec *lruvec)
{
	if (lru_gen_del_folio(lruvec, page, false))
		return;

	trace_android_vh_del_page_from_lrulist(page, false, page_lru(page));
	list_del(&page->lru);
	update_lru_size(lruvec, page_lru(page), page_zonenum(page),
			-thp_nr_pages(page));
}

#ifdef CONFIG_ANON_VMA_NAME
/*
 * mmap_lock should be read-locked when calling anon_vma_name(). Caller should
 * either keep holding the lock while using the returned pointer or it should
 * raise anon_vma_name refcount before releasing the lock.
 */
extern struct anon_vma_name *anon_vma_name(struct vm_area_struct *vma);
extern struct anon_vma_name *anon_vma_name_alloc(const char *name);
extern void anon_vma_name_free(struct kref *kref);

/* mmap_lock should be read-locked */
static inline void anon_vma_name_get(struct anon_vma_name *anon_name)
{
	if (anon_name)
		kref_get(&anon_name->kref);
}

static inline void anon_vma_name_put(struct anon_vma_name *anon_name)
{
	if (anon_name)
		kref_put(&anon_name->kref, anon_vma_name_free);
}

static inline
struct anon_vma_name *anon_vma_name_reuse(struct anon_vma_name *anon_name)
{
	/* Prevent anon_name refcount saturation early on */
	if (kref_read(&anon_name->kref) < REFCOUNT_MAX) {
		anon_vma_name_get(anon_name);
		return anon_name;

	}
	return anon_vma_name_alloc(anon_name->name);
}

static inline void dup_anon_vma_name(struct vm_area_struct *orig_vma,
				     struct vm_area_struct *new_vma)
{
	struct anon_vma_name *anon_name = anon_vma_name(orig_vma);

	if (anon_name)
		new_vma->anon_name = anon_vma_name_reuse(anon_name);
}

static inline void free_anon_vma_name(struct vm_area_struct *vma)
{
	/*
	 * Not using anon_vma_name because it generates a warning if mmap_lock
	 * is not held, which might be the case here.
	 */
	if (!vma->vm_file)
		anon_vma_name_put(vma->anon_name);
}

static inline bool anon_vma_name_eq(struct anon_vma_name *anon_name1,
				    struct anon_vma_name *anon_name2)
{
	if (anon_name1 == anon_name2)
		return true;

	return anon_name1 && anon_name2 &&
		!strcmp(anon_name1->name, anon_name2->name);
}
#else /* CONFIG_ANON_VMA_NAME */
static inline struct anon_vma_name *anon_vma_name(struct vm_area_struct *vma)
{
	return NULL;
}

static inline struct anon_vma_name *anon_vma_name_alloc(const char *name)
{
	return NULL;
}

static inline void anon_vma_name_get(struct anon_vma_name *anon_name) {}
static inline void anon_vma_name_put(struct anon_vma_name *anon_name) {}
static inline void dup_anon_vma_name(struct vm_area_struct *orig_vma,
				     struct vm_area_struct *new_vma) {}
static inline void free_anon_vma_name(struct vm_area_struct *vma) {}

static inline bool anon_vma_name_eq(struct anon_vma_name *anon_name1,
				    struct anon_vma_name *anon_name2)
{
	return true;
}

#endif  /* CONFIG_ANON_VMA_NAME */

#endif
