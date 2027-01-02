package com.furwolf.openvowifi.data.local

import androidx.room.Database
import androidx.room.RoomDatabase
import com.furwolf.openvowifi.data.local.dao.CallLogDao
import com.furwolf.openvowifi.data.local.dao.SmsDao
import com.furwolf.openvowifi.data.local.entity.CallLogDbEntity
import com.furwolf.openvowifi.data.local.entity.SmsMessageDbEntity

@Database(
    entities = [
        SmsMessageDbEntity::class,
        CallLogDbEntity::class
    ],
    version = 1,
    exportSchema = true
)
abstract class OpenVoWiFiDatabase : RoomDatabase() {
    abstract fun smsDao(): SmsDao
    abstract fun callLogDao(): CallLogDao

    companion object {
        const val DB_NAME = "openvowifi.db"
    }
}
