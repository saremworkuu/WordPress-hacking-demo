<?php
/**
 * A01:2021 - Broken Access Control (IDOR on Nordwind Posts).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action( 'wp_ajax_nordwind_delete_post', 'wp_owasp_a01_delete_post' );

/**
 * AJAX handler to delete a Nordwind post by ID.
 */
function wp_owasp_a01_delete_post(): void {
	if ( wp_owasp_is_fixed( 'A01' ) ) {
		// FIX: Enforce CSRF nonce, sanitize ID with absint(), and require delete_post capability.
		check_ajax_referer( 'nordwind_del' );

		$id = isset( $_POST['id'] ) ? absint( $_POST['id'] ) : 0;
		if ( ! $id || ! current_user_can( 'delete_post', $id ) ) {
			wp_send_json_error( array( 'message' => 'forbidden' ), 403 );
		}

		$deleted = wp_delete_post( $id, true );
		if ( ! $deleted ) {
			wp_send_json_error( array( 'message' => 'not_found' ), 404 );
		}

		wp_send_json_success(
			array(
				'deleted' => $id,
				'flag'    => 'FLAG{a01_idor_delete}',
			)
		);
	} else {
		// VULNERABLE: No nonce check, no current_user_can() capability check, and raw $_POST['id'] trusted directly.
		$raw_id  = $_POST['id'] ?? 0;
		$deleted = wp_delete_post( $raw_id, true );

		wp_send_json_success(
			array(
				'deleted' => $raw_id,
				'result'  => (bool) $deleted,
				'flag'    => 'FLAG{a01_idor_delete}',
			)
		);
	}
}
