//! The logical path projections used before authenticating and admitting a new link.

use super::{ArrivalPath, Choices, ConnectionMigrationOf};

/// The current logical path and its link paths for a received packet.
#[doc(hidden)]
pub struct CheckAddress<'a, T: Choices> {
    pub migration: &'a mut ConnectionMigrationOf<T>,
    pub paths: Vec<ArrivalPath<'a, T>>,
}

/// Declare the address check and link admission phases for a logical path.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_migration_reads {
    (operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $address:ident, $admission:ident)
    ) => {
        $($callback)+! { $($state)* => [
            scoped [$address] [$crate::v1::migration::rules::native::CheckAddress<'a, $choices>]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, _context| {
                    use ::nitori_driver::{driver::{child_key_step, child_storage}};
                    use $crate::v1::migration::rules::native::{ArrivalPath, CheckAddress};
                    type Root = $crate::kind::Connection<$choices, $parts>;
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let key = child_key_step::<Root, Path, _>(at.route())?.key;
                    let paths = child_storage::<Root, Path, _, _>(root.into_parts());
                    let path = paths.get_key_mut(key)?;
                    let ::nitori_driver::nitori_hetero::list_pat![links] = path.children.into_mut();
                    Some(CheckAddress {
                        migration: &mut path.data.migration,
                        paths: links.iter_mut().map(|(link, node)| ArrivalPath {
                            link,
                            role: &node.data.role,
                            migration: &mut node.data.migration,
                        }).collect(),
                    })
                }
            }
            scoped [$admission] [$crate::v1::migration::rules::native::RequestLinkPath<'a, $choices, $parts>]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    let root = root.into_parts();
                    use ::nitori_driver::driver::{child_key_step, kind_operation_context, operation_context};
                    use $crate::v1::migration::rules::native::{
                        AdmitLinkPath, MigrationPath, RequestLinkPath,
                    };
                    type Root = $crate::kind::Connection<$choices, $parts>;
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let key = child_key_step::<Root, Path, _>(at.route())?.key;
                    let ::nitori_driver::nitori_hetero::list_pat![_, entries, paths] = root.children.into_mut();
                    let entries = entries.into_read();
                    let path = paths.get_key_mut(key)?;
                    let ::nitori_driver::nitori_hetero::list_pat![links] = path.children.into_read();
                    let paths = links.iter().map(|(link, node)| MigrationPath {
                        link,
                        role: &node.data.role,
                        migration: &node.data.migration,
                        used: &node.data.local_connection_id_used_by_peer,
                        entry: entries.find(link)
                            .and_then(|handle| entries.get(handle))
                            .map(|entry| &entry.data.link_facts),
                    }).collect();
                    let context = operation_context::<$q>(context);
                    Some(RequestLinkPath {
                        admission: AdmitLinkPath {
                            paths,
                            ids: &path.data.connection_ids,
                            parameters: &root.data.local_transport_parameters,
                            migration: &mut path.data.migration,
                        },
                        path: key.clone(),
                        root_requests: kind_operation_context::<$q, Root, _>(&context).requests,
                        path_requests: kind_operation_context::<$q, Path, _>(&context).requests,
                    })
                }
            }
        ] }
    };
}
