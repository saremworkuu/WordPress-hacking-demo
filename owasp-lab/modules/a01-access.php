<?php
/**
 * A01:2021 - Broken Access Control (IDOR / Missing Function-Level Access Control).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action( 'wp_ajax_lab_delete_post', 'lab_a01_delete_post' );

/**
 * AJAX handler to delete a post by ID.
 */
function lab_a01_delete_post(): void {
	if ( lab_secure() ) {
		// FIX: Verify AJAX nonce, sanitize ID with absint(), and enforce delete_post capability.
		check_ajax_referer( 'lab_del' );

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
				'flag'    => lab_flag( 'a01' ),
			)
		);
	} else {
		// VULNERABLE: No nonce check, no current_user_can() capability check, and raw $_POST['id'] used directly.
		$raw_id  = $_POST['id'] ?? 0;
		$deleted = wp_delete_post( $raw_id, true );

		wp_send_json_success(
			array(
				'deleted' => $raw_id,
				'result'  => (bool) $deleted,
				'flag'    => lab_flag( 'a01' ),
			)
		);
	}
}
