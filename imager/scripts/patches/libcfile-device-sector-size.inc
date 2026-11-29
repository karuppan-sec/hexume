	/* DFIR-Suite patch (scripts/patches/libcfile-device-sector-size.inc, inserted by build-libyal.sh):
	 * FILE_ALIGNMENT_INFO.AlignmentRequirement is a buffer alignment mask (0, 1, 511, ...), not the
	 * sector size. With it as block size, reads from a raw volume such as \\.\C: are not padded to
	 * whole sectors and Windows rejects them ("The parameter is incorrect"). Take the logical sector
	 * size from the device instead, at least 512 bytes.
	 */
	{
		DISK_GEOMETRY dfir_disk_geometry;
		DWORD dfir_response_count = 0;

		if( ( DeviceIoControl(
		       internal_file->handle,
		       IOCTL_DISK_GET_DRIVE_GEOMETRY,
		       NULL,
		       0,
		       &dfir_disk_geometry,
		       (DWORD) sizeof( DISK_GEOMETRY ),
		       &dfir_response_count,
		       NULL ) != FALSE )
		 && ( dfir_disk_geometry.BytesPerSector > bytes_per_sector ) )
		{
			bytes_per_sector = (uint32_t) dfir_disk_geometry.BytesPerSector;
		}
		if( bytes_per_sector < 512 )
		{
			bytes_per_sector = 512;
		}
	}
