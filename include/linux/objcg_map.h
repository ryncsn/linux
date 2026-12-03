/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_OBJCG_MAP_H
#define _LINUX_OBJCG_MAP_H

#include <linux/bitmap.h>
#include <linux/gfp_types.h>
#include <linux/rcupdate.h>
#include <linux/types.h>

struct obj_cgroup;

/**
 * struct objcg_map - object cgroup ownership of a container's slots
 * @objcg: the object cgroup owning the slots set in @bitmap, on which a
 *	   reference is held
 * @next: the next map of the container, an RCU protected link
 * @rcu: used to defer the free (and the objcg put) past lockless readers
 * @bitmap: one bit per slot of the container, set if @objcg owns the slot
 *
 * A container has a fixed number of slots.  Usually all of them belong to
 * one cgroup; then just one map is needed and every operation is a single
 * inlined bitmap access.
 *
 * @next is left pointing at its successor even after the map is unlinked, so
 * that a lockless reader which already reached the map can finish walking the
 * chain; see objcg_maps_get().  It cannot share storage with @rcu for the
 * same reason, call_rcu() writes through the head it is given.
 */
struct objcg_map {
	struct obj_cgroup *objcg;
	struct objcg_map *next;
	struct rcu_head rcu;
	unsigned long bitmap[];
};

#ifdef CONFIG_MEMCG

/**
 * struct objcg_maps - ownership records of one container's slots
 * @head: chain of objcg_map, one per cgroup owning a slot
 *
 * Writers hold the container lock, which serialises both the chain and the
 * bitmap updates: the bit operations are plain read-modify-writes, and
 * objcg_maps_set() has to look a map up before it can insert one.  Readers
 * take no lock at all, they only walk @head under the RCU read lock.  An
 * xa_node with an exclusive owner keeps @head empty.
 */
struct objcg_maps {
	struct objcg_map *head;
};

int __objcg_maps_set(struct objcg_maps *maps, unsigned int bit,
		     struct obj_cgroup *objcg, unsigned int nbits, gfp_t gfp);
void __objcg_maps_clear(struct objcg_maps *maps, unsigned int bit,
			unsigned int nbits);
void __objcg_maps_clear_last(struct objcg_maps *maps);
struct obj_cgroup *__objcg_maps_get(const struct objcg_maps *maps,
				    unsigned int bit);
void objcg_maps_destroy(struct objcg_maps *maps);

/**
 * objcg_maps_empty - no ownership records
 * @maps: the container's records
 */
static inline bool objcg_maps_empty(const struct objcg_maps *maps)
{
	return !READ_ONCE(maps->head);
}

/**
 * objcg_maps_set - record @objcg as owner of slot @bit
 * @maps: the container's records
 * @bit: the slot to record
 * @objcg: the object cgroup owning the slot
 * @nbits: the number of slots of the container
 * @gfp: allocation flags, used only if a new map is needed
 *
 * The caller must hold the container lock.  Allocation is best effort:
 * failure leaves the slot unrecorded.
 *
 * Return: %0 on success, %-ENOMEM if a new map was needed and could not be
 * obtained.
 */
static inline int objcg_maps_set(struct objcg_maps *maps, unsigned int bit,
				 struct obj_cgroup *objcg, unsigned int nbits,
				 gfp_t gfp)
{
	struct objcg_map *map = READ_ONCE(maps->head);

	if (map && !READ_ONCE(map->next) && map->objcg == objcg) {
		__set_bit(bit, map->bitmap);
		return 0;
	}
	return __objcg_maps_set(maps, bit, objcg, nbits, gfp);
}

/**
 * objcg_maps_clear - clear the ownership record of slot @bit
 * @maps: the container's records
 * @bit: the slot to clear, it may have no record
 * @nbits: the number of slots of the container
 *
 * The caller must hold the container lock.  The map is freed and its objcg
 * reference is dropped once its last slot is cleared.
 */
static inline void objcg_maps_clear(struct objcg_maps *maps, unsigned int bit,
				    unsigned int nbits)
{
	struct objcg_map *map = READ_ONCE(maps->head);

	if (!map)
		return;
	if (!READ_ONCE(map->next)) {
		if (!test_bit(bit, map->bitmap))
			return;
		__clear_bit(bit, map->bitmap);
		if (!bitmap_empty(map->bitmap, nbits))
			return;
		__objcg_maps_clear_last(maps);
		return;
	}
	__objcg_maps_clear(maps, bit, nbits);
}

/**
 * objcg_maps_get - get the object cgroup owning slot @bit
 * @maps: the container's records
 * @bit: the slot to look up
 *
 * The caller must hold the container lock, or look the slot up without one by
 * being in an RCU read-side critical section, which is what the shadow record
 * readers do.  Walking the chain is safe without a lock because of how a map
 * is removed:
 *
 *  - An unlink rewrites the link that pointed at the map, leaves @next alone
 *    and only then queues the map's RCU callback.  A reader that already
 *    reached the map therefore keeps walking nodes that were live when it
 *    read the link, and each such link was fixed before that node's grace
 *    period started; this is the list_del_rcu() argument, one link at a
 *    time down the chain.
 *  - The map and the reference on @objcg are both dropped from an RCU
 *    callback, so they outlive every reader that could still be at them.
 *
 * A reader racing with objcg_maps_set() may still miss a record that is being
 * added.  Callers that must not lose one publish the slot (the shadow value,
 * the swap table entry) only once the record is set, and still treat a
 * missing record as "no owner" rather than as an error.
 *
 * Return: the object cgroup owning @bit, %NULL if the slot has no record.
 */
static inline struct obj_cgroup *objcg_maps_get(const struct objcg_maps *maps,
						unsigned int bit)
{
	struct objcg_map *map = READ_ONCE(maps->head);

	if (!map)
		return NULL;
	if (!READ_ONCE(map->next))
		return test_bit(bit, map->bitmap) ? READ_ONCE(map->objcg) : NULL;
	return __objcg_maps_get(maps, bit);
}

#else /* !CONFIG_MEMCG */

struct objcg_maps { };

static inline int objcg_maps_set(struct objcg_maps *maps, unsigned int bit,
				 struct obj_cgroup *objcg, unsigned int nbits,
				 gfp_t gfp)
{
	return 0;
}

static inline void objcg_maps_clear(struct objcg_maps *maps, unsigned int bit,
				    unsigned int nbits)
{
}

static inline void objcg_maps_destroy(struct objcg_maps *maps)
{
}

static inline struct obj_cgroup *objcg_maps_get(const struct objcg_maps *maps,
						unsigned int bit)
{
	return NULL;
}

static inline bool objcg_maps_empty(const struct objcg_maps *maps)
{
	return true;
}

#endif /* CONFIG_MEMCG */
#endif /* _LINUX_OBJCG_MAP_H */
