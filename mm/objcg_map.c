// SPDX-License-Identifier: GPL-2.0
/*
 * Object cgroup ownership maps
 *
 * A container (an xa_node or a swap cluster) has a fixed number of slots.
 * Slots that have to remember their cgroup point at one of the container's
 * objcg_map, each carrying a bitmap with one bit per slot; the container
 * keeps its maps in an objcg_maps chain, one map per cgroup owning a slot.
 *
 * Every update of a chain happens under the container lock, so a map is
 * published with a plain prepend.  Lookups may run without any lock, see
 * objcg_maps_get().
 */
#include <linux/memcontrol.h>
#include <linux/objcg_map.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>

/*
 * A fresh map owns no slot yet, so kzalloc() zeroes the bitmap for us.  The
 * caller sets the bit of the slot it is recording before publishing the map.
 */
static struct objcg_map *objcg_map_alloc(struct obj_cgroup *objcg,
					 unsigned int nbits, gfp_t gfp)
{
	struct objcg_map *map;

	map = kzalloc(struct_size(map, bitmap, BITS_TO_LONGS(nbits)), gfp);
	if (!map)
		return NULL;

	obj_cgroup_get(objcg);
	map->objcg = objcg;
	return map;
}

/*
 * A lockless reader may still be looking at the bitmap, and may return
 * map->objcg after the map has been unlinked.  Defer both the objcg put
 * and the free until that reader is gone.
 */
static void objcg_map_free_rcu(struct rcu_head *head)
{
	struct objcg_map *map = container_of(head, struct objcg_map, rcu);

	obj_cgroup_put(map->objcg);
	kfree(map);
}

static void objcg_map_free(struct objcg_map *map)
{
	call_rcu(&map->rcu, objcg_map_free_rcu);
}

static struct objcg_map *objcg_maps_find(const struct objcg_maps *maps,
					 struct obj_cgroup *objcg)
{
	struct objcg_map *map;

	for (map = READ_ONCE(maps->head); map; map = READ_ONCE(map->next)) {
		if (map->objcg == objcg)
			return map;
	}

	return NULL;
}

/**
 * __objcg_maps_set - slow path: a new map or a multi-map chain
 * @maps: the container's records
 * @bit: the slot to record
 * @objcg: the object cgroup owning the slot
 * @nbits: the number of slots of the container
 * @gfp: allocation flags, used only if a new map is needed
 *
 * The caller must hold the container lock.  Allocation is best effort:
 * failure leaves the slot unrecorded, which only costs the refault hint.
 *
 * Return: %0 on success, %-ENOMEM if a new map was needed and could not be
 * obtained.
 */
int __objcg_maps_set(struct objcg_maps *maps, unsigned int bit,
		     struct obj_cgroup *objcg, unsigned int nbits, gfp_t gfp)
{
	struct objcg_map *map = objcg_maps_find(maps, objcg);

	if (map) {
		__set_bit(bit, map->bitmap);
		return 0;
	}

	map = objcg_map_alloc(objcg, nbits, gfp);
	if (!map)
		return -ENOMEM;

	/* Publish it with @bit already set, see objcg_maps_get(). */
	__set_bit(bit, map->bitmap);
	rcu_assign_pointer(map->next, READ_ONCE(maps->head));
	rcu_assign_pointer(maps->head, map);
	return 0;
}

/**
 * __objcg_maps_clear - slow path for a chain of several maps
 * @maps: the container's records
 * @bit: the slot to clear, it may have no exception
 * @nbits: the number of slots of the container
 *
 * The caller must hold the container lock.  The map is freed and its objcg
 * reference is dropped once its last slot is cleared.
 */
void __objcg_maps_clear(struct objcg_maps *maps, unsigned int bit,
			unsigned int nbits)
{
	struct objcg_map **pprev = &maps->head;
	struct objcg_map *map = READ_ONCE(*pprev);

	for (; map; pprev = &map->next, map = READ_ONCE(*pprev)) {
		if (!test_bit(bit, map->bitmap))
			continue;

		__clear_bit(bit, map->bitmap);
		if (bitmap_empty(map->bitmap, nbits)) {
			/*
			 * Detach it by rewriting the link to it only: its own
			 * @next has to stay for readers that still have it.
			 */
			rcu_assign_pointer(*pprev, READ_ONCE(map->next));
			objcg_map_free(map);
		}
		return;
	}
}

/* Unlink and free the single (now empty) map at the head. */
void __objcg_maps_clear_last(struct objcg_maps *maps)
{
	struct objcg_map *map = READ_ONCE(maps->head);

	rcu_assign_pointer(maps->head, READ_ONCE(map->next));
	objcg_map_free(map);
}

/**
 * objcg_maps_destroy - drop all exception records of a container
 * @maps: the container's records
 *
 * The caller must hold the container lock, or otherwise ensure that the
 * container is no longer reachable.  Used when a container is destroyed.
 */
void objcg_maps_destroy(struct objcg_maps *maps)
{
	struct objcg_map *map = READ_ONCE(maps->head);

	rcu_assign_pointer(maps->head, NULL);
	while (map) {
		struct objcg_map *next = READ_ONCE(map->next);

		objcg_map_free(map);
		map = next;
	}
}

/**
 * __objcg_maps_get - slow path for a chain of several maps
 * @maps: the container's records
 * @bit: the slot to look up
 *
 * See objcg_maps_get() for the locking rules; this walks the whole chain.
 *
 * Return: the object cgroup owning @bit, %NULL if the slot has no exception.
 */
struct obj_cgroup *__objcg_maps_get(const struct objcg_maps *maps,
				     unsigned int bit)
{
	struct objcg_map *map;

	for (map = READ_ONCE(maps->head); map; map = READ_ONCE(map->next)) {
		if (test_bit(bit, map->bitmap))
			return READ_ONCE(map->objcg);
	}

	return NULL;
}
