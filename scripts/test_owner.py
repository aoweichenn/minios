import unittest

from host_cpp import run_cpp


class ScopedOwnerTests(unittest.TestCase):
    def test_transfer_and_early_return(self):
        run_cpp(r"""
#include <assert.h>
#include <lib/owner.hpp>
#include <lib/types.hpp>

struct Resource {
    u32 returns = 0;
};

void dispose(Resource* resource) {
    ++resource->returns;
}

using Owner = lib::ScopedOwner<Resource, dispose>;
static_assert(sizeof(Owner) == sizeof(Resource*));

void borrow(Resource* resource) {
    Owner owner(resource);
    if (owner) {
        assert(owner.get() == resource);
        return;
    }
}

int main() {
    Resource resource;
    borrow(nullptr);
    borrow(&resource);
    assert(resource.returns == 1);
    {
        Owner owner(&resource);
        assert(owner.release() == &resource);
        assert(!owner);
        assert(owner.release() == nullptr);
    }
    assert(resource.returns == 1);
    dispose(&resource);
    assert(resource.returns == 2);
}
""")
