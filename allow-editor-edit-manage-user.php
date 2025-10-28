/**
 * Grant Editors basic user management caps (without admin privileges)
 * Run once on init (safe to leave; it will only add missing caps).
 */
function tpc_allow_editors_manage_users() {
    $role = get_role( 'editor' );
    if ( ! $role ) {
        return;
    }

    $caps = [
        'list_users',
        'edit_users',
        'create_users',
        'delete_users',
        'promote_users',
    ];

    foreach ( $caps as $cap ) {
        if ( ! $role->has_cap( $cap ) ) {
            $role->add_cap( $cap );
        }
    }
}
add_action( 'init', 'tpc_allow_editors_manage_users' );


/**
 * Prevent Editors from editing, deleting or promoting Administrator accounts.
 * Use map_meta_cap to reliably block these operations.
 */
function tpc_map_meta_cap_restrict_editors( $caps, $cap, $user_id, $args ) {
    // Only intervene for editors (and not for admins)
    $user = get_userdata( $user_id );
    if ( ! $user ) {
        return $caps;
    }

    // If current user is an administrator, allow everything (do not restrict).
    if ( in_array( 'administrator', (array) $user->roles, true ) ) {
        return $caps;
    }

    // If current user is not an editor, do nothing
    if ( ! in_array( 'editor', (array) $user->roles, true ) ) {
        return $caps;
    }

    // Caps we want to guard (these use a target user id in $args[0])
    $guard_caps = array( 'edit_user', 'delete_user', 'promote_user' );

    if ( in_array( $cap, $guard_caps, true ) ) {
        // ensure a target user id exists (some hooks pass in different indices)
        $target_id = 0;
        if ( isset( $args[0] ) && is_numeric( $args[0] ) ) {
            $target_id = (int) $args[0];
        } elseif ( isset( $args[1] ) && is_numeric( $args[1] ) ) {
            $target_id = (int) $args[1];
        }

        if ( $target_id ) {
            $target = get_userdata( $target_id );
            if ( $target && in_array( 'administrator', (array) $target->roles, true ) ) {
                // Deny by mapping to a capability no one has
                return array( 'do_not_allow' );
            }
        }
    }

    return $caps;
}
add_filter( 'map_meta_cap', 'tpc_map_meta_cap_restrict_editors', 10, 4 );


/**
 * Prevent Editors from assigning the Administrator role in the user creation/edit screens.
 * This removes Administrator (and optionally Editor) from the dropdown / assignable roles.
 */
function tpc_limit_editor_assignable_roles( $editable_roles ) {
    if ( current_user_can( 'administrator' ) ) {
        return $editable_roles;
    }

    if ( current_user_can( 'editor' ) ) {
        // Remove administrator so editors can't assign it
        if ( isset( $editable_roles['administrator'] ) ) {
            unset( $editable_roles['administrator'] );
        }

        // Optional: prevent creating new editors by removing the editor role too
        // unset( $editable_roles['editor'] );
    }

    return $editable_roles;
}
add_filter( 'editable_roles', 'tpc_limit_editor_assignable_roles' );


/**
 * Extra safety: prevent role assignment to administrator via programmatic POST.
 * Blocks attempts to set role=administrator in requests from Editors.
 */
function tpc_block_editor_promote_to_admin_on_save( $user_id ) {
    // Current user
    $current = wp_get_current_user();
    if ( ! in_array( 'editor', (array) $current->roles, true ) ) {
        return;
    }

    // If the request is trying to set the role to administrator, stop it.
    if ( isset( $_POST['role'] ) && 'administrator' === $_POST['role'] ) {
        // reset role to a safe default (subscriber) or abort
        remove_action( 'profile_update', 'tpc_block_editor_promote_to_admin_on_save' );
        wp_update_user( array( 'ID' => $user_id, 'role' => 'subscriber' ) );
        // Note: we don't exit/kill—just quietly ensure admin role isn't set.
    }
}
add_action( 'user_register', 'tpc_block_editor_promote_to_admin_on_save', 10, 1 );
add_action( 'profile_update', 'tpc_block_editor_promote_to_admin_on_save', 10, 1 );
