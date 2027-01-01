<?php
/**
 * ISC License
 *
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/**
 * Templates of the settings of a plug-in page (a form block with 'presets'): the saved values of the form with the
 * project files they use (playbook, BP JSON) - kept per user, for any project of this user with the same page. Exported
 * as one JSON file another user, also of another installation, imports. Personal: nobody else sees them, no API token.
 */
trait ViewerAppPresets
{
    /** what an exported template says it is, and its format */
    const PRESET_MARK = 'config viewer settings template';
    /** templates of a user per form, files of a template, size of all its files together */
    private const PRESETS_MAX = 50;
    private const PRESET_FILES_MAX = 200;
    private const PRESET_SIZE_MAX = 8388608;

    /** the form of the request: the project, the page, the block - only with a login, and only for a form with templates */
    private function presetBlock( array $user, $pid, $key, $block, string $role = 'read' ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not with an API token: templates belong to a user, not to one project', 403 );
        $p = $this->projectGet( $user, $pid, $role );
        self::needUnlimited( $p, 'templates of settings' );
        $pg = $this->pluginPage( $key );
        self::pageForProject( $p, $pg );
        $b = is_string( $block ) ? ( $pg['blocks'][$block] ?? null ) : null;
        if( $b === null || empty( $b['presets'] ) )
            throw new ViewerException( 'not found', 404 );
        return array( $p, $pg, $b );
    }

    /** one template of this user for this form */
    private function presetRow( array $user, string $key, array $b, $sid ): array
    {
        $r = is_string( $sid ) ? $this->q( 'SELECT * FROM user_presets WHERE sid = ? AND user_id = ? AND page = ? AND block = ?', array( $sid, $user['id'], $key, $b['name'] ) )->fetch() : FALSE;
        if( !$r )
            throw new ViewerException( 'not found', 404 );
        return $r;
    }

    /** GET …/blocks/<form>/presets: the templates of this user for this form - names, times, the names of their files */
    public function presetList( array $user, $pid, $key, $block ): array
    {
        list( , , $b ) = $this->presetBlock( $user, $pid, $key, $block );
        $out = array();
        foreach( $this->q( 'SELECT * FROM user_presets WHERE user_id = ? AND page = ? AND block = ? ORDER BY name COLLATE NOCASE', array( $user['id'], $key, $b['name'] ) )->fetchAll() as $r )
            $out[] = array( 'sid' => $r['sid'], 'name' => $r['name'], 'created' => (int)$r['created'],
                'files' => array_values( array_unique( array_column( json_decode( $r['data'], TRUE )['files'] ?? array(), 'name' ) ) ) );
        return array( 'presets' => $out );
    }

    private function presetStore( array $user, string $key, array $b, string $name, array $values, array $files ): array
    {
        if( count( $files ) > self::PRESET_FILES_MAX || array_sum( array_map( 'strlen', array_column( $files, 'content' ) ) ) > self::PRESET_SIZE_MAX )
            throw new ViewerException( 'the files of the template are too large (at most ' . self::PRESET_FILES_MAX . ' files, ' . ( self::PRESET_SIZE_MAX / 1048576 ) . ' MB)', 413 );
        $n = (int)$this->q( 'SELECT COUNT(*) FROM user_presets WHERE user_id = ? AND page = ? AND block = ?', array( $user['id'], $key, $b['name'] ) )->fetchColumn();
        if( $n >= self::PRESETS_MAX )
            throw new ViewerException( 'at most ' . self::PRESETS_MAX . ' templates', 409 );
        $sid = self::randomId();
        $data = json_encode( array( 'values' => (object)$values, 'files' => $files ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
        if( $data === FALSE )
            throw new ViewerException( 'the template can not be stored: a file is no UTF-8 text', 400 );
        $this->q( 'INSERT INTO user_presets (sid, user_id, page, block, name, data, created) VALUES (?,?,?,?,?,?,?)', array( $sid, $user['id'], $key, $b['name'], $name, $data, time() ) );
        return array( 'sid' => $sid, 'name' => $name );
    }

    private function presetNamed( array $user, string $key, array $b, string $name )
    {
        return $this->q( 'SELECT sid FROM user_presets WHERE user_id = ? AND page = ? AND block = ? AND name = ?', array( $user['id'], $key, $b['name'], $name ) )->fetchColumn();
    }

    /** POST …/blocks/<form>/presets {name, replace}: the saved values of the form and their files as a template of this user */
    public function presetSave( array $user, $pid, $key, $block, array $in ): array
    {
        list( $p, $pg, $b ) = $this->presetBlock( $user, $pid, $key, $block );
        $name = self::checkLabel( $in['name'] ?? null, 'name of the template', 80 );
        $stored = $this->pluginPageStored( $p, $key, $pg );
        if( $stored[$b['name']]['saved_at'] === null )
            throw new ViewerException( 'save the settings first', 409 );
        $values = $stored[$b['name']]['values'];
        $files = array();
        $add = function( ?string $field, $fid ) use ( $p, &$files ) {
            $f = $this->fileGet( $p, $fid );
            if( in_array( $f['kind'], ViewerPlugins::FIELD_FILE_KINDS, TRUE ) )
                $files[] = array( 'field' => $field, 'kind' => $f['kind'], 'name' => $f['name'], 'content' => (string)file_get_contents( $f['path'] ) );
        };
        foreach( $b['fields'] as $n => $f )
            if( $f['type'] === 'file' && ( $values[$n] ?? null ) !== null )
            {
                try { $add( $n, $values[$n] ); }
                catch( ViewerException $e ) { throw new ViewerException( $f['label'] . ': the file of the settings is not in the project any more', 409 ); }
                unset( $values[$n] );
            }
        // files the settings use without a field of their own (e.g. every type playbook of the project)
        if( $b['presetFiles'] !== null )
        {
            $saved = array_map( function( $s ) { return $s['values']; }, $stored );
            foreach( (array)( $b['presetFiles'] )( $saved[$b['name']], new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) ) as $fid )
                $add( null, $fid );
        }
        $this->db->beginTransaction();
        try
        {
            if( ( $old = $this->presetNamed( $user, $key, $b, $name ) ) !== FALSE )
            {
                if( ( $in['replace'] ?? FALSE ) !== TRUE )
                    throw new ViewerException( 'a template with this name exists', 409 );
                $this->q( 'DELETE FROM user_presets WHERE sid = ?', array( $old ) );
            }
            $r = $this->presetStore( $user, $key, $b, $name, $values, $files );
            $this->db->commit();
            return $r;
        }
        catch( Throwable $e )
        {
            $this->db->rollBack();
            throw $e;
        }
    }

    /** DELETE …/blocks/<form>/presets/<sid> */
    public function presetDelete( array $user, $pid, $key, $block, $sid ): void
    {
        list( , , $b ) = $this->presetBlock( $user, $pid, $key, $block );
        $this->q( 'DELETE FROM user_presets WHERE id = ?', array( $this->presetRow( $user, $key, $b, $sid )['id'] ) );
    }

    /** GET …/blocks/<form>/presets/<sid>: the template as a file to give to another user / installation */
    public function presetExport( array $user, $pid, $key, $block, $sid ): array
    {
        list( , , $b ) = $this->presetBlock( $user, $pid, $key, $block );
        $r = $this->presetRow( $user, $key, $b, $sid );
        $d = json_decode( $r['data'] );
        return array( 'type' => 'application/json', 'name' => 'settings-' . $key . '-' . trim( preg_replace( '/[^A-Za-z0-9._-]+/', '_', $r['name'] ), '_' ) . '.json',
            'body' => json_encode( array( 'type' => self::PRESET_MARK, 'format' => 1, 'page' => $key, 'block' => $b['name'], 'name' => $r['name'], 'values' => $d->values, 'files' => $d->files ),
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
    }

    /** a file of a template is checked as an upload of its kind */
    private function presetFileCheck( $f ): array
    {
        if( !is_array( $f ) || !in_array( $f['kind'] ?? null, ViewerPlugins::FIELD_FILE_KINDS, TRUE ) || !is_string( $f['content'] ?? null ) || !( ( $f['field'] ?? null ) === null || is_string( $f['field'] ) ) )
            throw new ViewerException( 'a file of the template: field, kind (' . implode( ', ', ViewerPlugins::FIELD_FILE_KINDS ) . '), name and content expected', 400 );
        $name = self::checkLabel( basename( str_replace( '\\', '/', (string)( is_string( $f['name'] ?? null ) ? $f['name'] : '' ) ) ), 'file name', 120 );
        if( strlen( $f['content'] ) > self::FILE_MAX )
            throw new ViewerException( $name . ': file too large', 413 );
        $j = json_decode( $f['content'], TRUE );
        if( !is_array( $j ) )
            throw new ViewerException( $name . ': not a JSON file', 400 );
        if( $f['kind'] === 'playbook' )
            try { $this->playbookCheck( $j ); }
            catch( ViewerException $e ) { throw new ViewerException( $name . ': ' . $e->getMessage(), 400 ); }
        return array( 'field' => $f['field'] ?? null, 'kind' => $f['kind'], 'name' => $name, 'content' => $f['content'] );
    }

    /** POST …/blocks/<form>/presets/import (multipart, file): an exported template becomes one of this user */
    public function presetImport( array $user, $pid, $key, $block, ?array $upload ): array
    {
        list( , , $b ) = $this->presetBlock( $user, $pid, $key, $block );
        if( $upload === null || !is_string( $upload['tmp_name'] ?? null ) || ( $upload['error'] ?? 1 ) !== UPLOAD_ERR_OK || !is_uploaded_file( $upload['tmp_name'] ) )
            throw new ViewerException( 'no file uploaded (field "file")', 400 );
        // the content of the files is text in the JSON (quotes escaped): up to twice its size
        if( filesize( $upload['tmp_name'] ) > 2 * self::PRESET_SIZE_MAX )
            throw new ViewerException( 'file too large', 413 );
        $d = json_decode( (string)file_get_contents( $upload['tmp_name'] ), TRUE );
        if( !is_array( $d ) || ( $d['type'] ?? null ) !== self::PRESET_MARK || ( $d['format'] ?? null ) !== 1 || !is_array( $d['values'] ?? null ) || !is_array( $d['files'] ?? null ) )
            throw new ViewerException( 'not an exported template of settings', 400 );
        if( ( $d['page'] ?? null ) !== $key || ( $d['block'] ?? null ) !== $b['name'] )
            throw new ViewerException( 'a template of another page: ' . substr( preg_replace( '/[^a-z0-9_-]/', '', self::str( $d['page'] ?? '' ) ), 0, 80 ), 400 );
        if( count( $d['files'] ) > self::PRESET_FILES_MAX )
            throw new ViewerException( 'too many files', 413 );
        $files = array();
        foreach( $d['files'] as $f )
        {
            $f = $this->presetFileCheck( $f );
            if( $f['field'] !== null && ( ( $b['fields'][$f['field']]['type'] ?? null ) !== 'file' || $b['fields'][$f['field']]['kind'] !== $f['kind'] ) )
                throw new ViewerException( $f['name'] . ': no file of this form', 400 );
            $files[] = $f;
        }
        // every value by the type of its field; a field this version of the plug-in does not have is left out
        $values = array();
        foreach( $b['fields'] as $n => $f )
            if( $f['type'] !== 'file' && array_key_exists( $n, $d['values'] ) )
                try { $values[$n] = isset( $f['optionsOf'] ) ? substr( self::str( $d['values'][$n] ), 0, 200 ) : ViewerPlugins::fieldValue( array( 'required' => FALSE ) + $f, $d['values'][$n] ); }
                catch( Exception $e ) { throw new ViewerException( $f['label'] . ': ' . $e->getMessage(), 400 ); }
        // the name is taken: a number behind it
        $base = self::checkLabel( $d['name'] ?? null, 'name of the template', 80 );
        for( $name = $base, $i = 2; $this->presetNamed( $user, $key, $b, $name ) !== FALSE; $i++ )
            $name = substr( $base, 0, 72 ) . ' (' . $i . ')';
        return $this->presetStore( $user, $key, $b, $name, $values, $files );
    }

    /**
     * POST …/blocks/<form>/presets/<sid>: the template becomes the settings of this project. A file the project has already
     * (kind, name, content) is used, any other one is added to the project files; images this installation does not have
     * are left out. Saved as the form saves it (every check); when that fails the added files are removed again.
     * @return array added (names of the files), images (names left out)
     */
    public function presetApply( array $user, $pid, $key, $block, $sid ): array
    {
        list( $p, , $b ) = $this->presetBlock( $user, $pid, $key, $block, 'write' );
        $d = json_decode( $this->presetRow( $user, $key, $b, $sid )['data'], TRUE );
        $values = array_intersect_key( $d['values'], $b['fields'] );
        $missing = array();
        foreach( $b['fields'] as $n => $f )
            if( $f['type'] === 'images' && is_array( $values[$n] ?? null ) )
            {
                $have = array_merge( array( ViewerPlugins::IMAGE_VIEWER ), $this->runImages() );
                $missing = array_merge( $missing, array_diff( $values[$n], $have ) );
                $values[$n] = array_values( array_intersect( $values[$n], $have ) );
            }
        $new = array();
        $names = array();
        try
        {
            foreach( $d['files'] as $f )
            {
                // a field this version of the plug-in does not have any more
                if( $f['field'] !== null && ( $b['fields'][$f['field']]['type'] ?? null ) !== 'file' )
                    continue;
                $fid = null;
                // a field names its file: any one with this name and content (two files can have one name); a file without a
                // field is found by its name: only the newest counts
                foreach( $this->q( 'SELECT fid FROM files WHERE project_id = ? AND kind = ? AND name = ? ORDER BY id DESC' . ( $f['field'] === null ? ' LIMIT 1' : '' ),
                    array( $p['id'], $f['kind'], $f['name'] ) )->fetchAll() as $x )
                    try
                    {
                        if( $fid === null && file_get_contents( $this->fileGet( $p, $x['fid'] )['path'] ) === $f['content'] )
                            $fid = $x['fid'];
                    }
                    catch( ViewerException $e ) { }
                if( $fid === null )
                {
                    $this->presetFileCheck( $f );
                    $new[] = $fid = $this->fileCreate( $p, $user, $f['kind'], $f['name'], $f['content'] )['fid'];
                    $names[] = $f['name'];
                }
                if( $f['field'] !== null )
                    $values[$f['field']] = $fid;
            }
            $this->pluginPageSave( $user, $pid, $key, $block, array( 'values' => $values ) );
        }
        catch( Throwable $e )
        {
            foreach( $new as $fid )
                $this->fileDelete( $user, $pid, $fid );
            if( count( $missing ) && $e instanceof ViewerFieldException )
                throw new ViewerException( 'the template does not fit here - images this installation does not have: ' . implode( ', ', array_unique( $missing ) ), 400 );
            throw $e;
        }
        return array( 'added' => $names, 'images' => array_values( array_unique( $missing ) ) );
    }
}
