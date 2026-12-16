#!/bin/bash

die() {
  echo "Ошибка выполнения $1" >&2
  exit $1
}

usage() {
    echo "Использование: $0 [ИМЯ_ФАЙЛА_ОТЧЁТА]"
    echo "По умолчанию отчёт сохраняется в PASSPORT/inventory.txt"
    echo "Скрипт требует прав root или пользователя с рабочим sudo."
    echo "Коды ошибок: 100 - права, 200 - функция, 250 - утилита"
	echo "Для вывода этой справки добавьте ключ -h или --help"
}


check_privileges () {
  if [ "$EUID" -ne 0 ]; then
    echo "У вас недостаточно прав для запуска скрипта"
    exit 100
  fi
}

check_tool() {
  if [[ $(which "$1") == "" ]]; then
    echo "Команда $1 не найдена, перед запуском необходимо её установить"
    die 250
  fi
}

log_run() {
  cur_date=$(date +"%Y.%m.%d")
  echo "Скрипт был запущен: $cur_date" >> PASSPORT/log/report.log
  echo "Используемая версия скрипта: V3" >> PASSPORT/log/report.log
  echo "===================================" >> PASSPORT/log/report.log
}

write_section() {
  local title="$1"
  local content_file="$2"
  echo "=== $title ===" >> "$name".txt
  if [ -s "$content_file" ]; then
    cat "$content_file" >> "$name".txt
  else
    echo "Нет данных" >> "$name".txt
  fi
  echo "" >> "$name".txt
}

clean_up() {
  find PASSPORT/tmp -type f -name "*.tmp" -delete 2>/dev/null
}

mkdir -p PASSPORT/log
mkdir -p PASSPORT/tmp

if [[ $1 != "" ]]; then
  name=$1
else
  name="inventory"
fi

if [[ "$1" == "-h" || "$1" == "--help" ]]; then
  usage
  exit 0
fi

check_privileges

date > PASSPORT/tmp/date.tmp
hostname > PASSPORT/tmp/hostname.tmp
whoami > PASSPORT/tmp/whoami.tmp
who > PASSPORT/tmp/who.tmp
pwd > PASSPORT/tmp/pwd.tmp
ls -la > PASSPORT/tmp/ls.tmp

#проверка наличия утилит
check_tool lspci
check_tool dmidecode
check_tool lscpu
check_tool lastlog2
check_tool uname
check_tool lsmem
check_tool lsblk
check_tool blkid
check_tool blockdev
check_tool findmnt

#ядро и разрядность
uname -a > PASSPORT/tmp/uname.tmp
uname -m > PASSPORT/tmp/arch.tmp

#версия ОС
cat /etc/os-release > PASSPORT/tmp/os.tmp

#инфо о процессоре
lscpu > PASSPORT/tmp/lscpu.tmp

#инфо о памяти
lsmem > PASSPORT/tmp/lsmem.tmp

#устройства PCI
lspci > PASSPORT/tmp/lspci.tmp

#инфо о мат плате и биос
dmidecode -t baseboard > PASSPORT/tmp/baseboard.tmp
dmidecode -t bios > PASSPORT/tmp/bios.tmp

#пользователи (root и UID >= 1000)
> PASSPORT/tmp/users.tmp
# getent passwd выводит список всех пользователей, разделенный двоеточиями (имя:пароль:UID:...)
# awk отбирает строки, где 3-е поле (UID) равно 0 или больше/равно 1000 (но меньше 65534, чтобы отсечь nobody)
USERS=$(getent passwd | awk -F: '$3 == 0 || ($3 >= 1000 && $3 < 65534) {print $1}')
for user in $USERS; do
    echo "Пользователь: $user (UID: $(id -u "$user"))" >> PASSPORT/tmp/users.tmp
    echo "  Группы: $(id -nG "$user")" >> PASSPORT/tmp/users.tmp
    
    # Последний вход
    # lastlog -u показывает последний вход; tail -n 1 отрезает шапку таблицы, оставляя только строку с данными
    login_info=$(lastlog2 -u "$user" | tail -n 1)
    echo "  Последний вход: $login_info" >> PASSPORT/tmp/users.tmp
    
    # chage -l показывает информацию о пароле; grep оставляет строку со сменой пароля; cut берет текст после двоеточия
    pwd_changed=$(sudo LC_ALL=C chage -l "$user" | grep -E "Last password change" | cut -d: -f2 | xargs)
    echo "  Последняя смена пароля: ${pwd_changed:-Нет данных}" >> PASSPORT/tmp/users.tmp
    echo "-----------------------------------" >> PASSPORT/tmp/users.tmp
done

#параметры sshd
sshd -T | grep -E "^(permitrootlogin|port|logingracetime|maxauthtries|passwordauthentication|pubkeyauthentication) " > PASSPORT/tmp/sshd.tmp

#топ 5 процессов по памяти
ps -eo pid,ppid,user,%mem,cmd --sort=-%mem | head -n 6 > PASSPORT/tmp/top5.tmp

#подозрительные учетные записи
> PASSPORT/tmp/suspicious.tmp
echo "Пользователи с UID 0 (кроме root):" >> PASSPORT/tmp/suspicious.tmp
awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd >> PASSPORT/tmp/suspicious.tmp
echo "Пользователи с пустым паролем:" >> PASSPORT/tmp/suspicious.tmp
sudo awk -F: 'length($2) == 0 {print $1}' /etc/shadow 2>/dev/null >> PASSPORT/tmp/suspicious.tmp

#файлы с suid
find /usr/bin /usr/sbin -type f -perm -4000 > PASSPORT/tmp/suid.tmp

#ЛАБА 4: ДИСКОВАЯ ПОДСИСТЕМА
# Диски
> PASSPORT/tmp/disks.tmp     #lsblk вывод инфо о блочных устройствах
LC_ALL=C lsblk -dn -e7 -o NAME,SIZE,MODEL | while read -r name size model; do
    ss=$(LC_ALL=C blockdev --getss "/dev/$name" 2>/dev/null || echo "—")   #размер лог. сектора
    sz=$(LC_ALL=C blockdev --getsz "/dev/$name" 2>/dev/null || echo "—")   #размер устройства в секторах
    echo "Имя: /dev/$name | Объём: $size | Модель: ${model:-"—"} | Размер сектора: $ss | Кол-во секторов: $sz" >> PASSPORT/tmp/disks.tmp
done
if [ ! -s PASSPORT/tmp/disks.tmp ]; then echo "Физические диски не найдены" > PASSPORT/tmp/disks.tmp; fi

# Разделы
> PASSPORT/tmp/partitions.tmp
# TYPE=="part" фильтрует только разделы. PTTYPE - тип таблицы разделов (gpt/mbR), PARTUUID - идентификатор раздела
LC_ALL=C lsblk -n -o NAME,TYPE,PKNAME,SIZE,PTTYPE,PARTUUID | awk '$2=="part" {
    printf "Имя: /dev/%s | Родитель: /dev/%s | Размер: %s | Тип таблицы: %s | PARTUUID: %s\n", $1, $3, $4, ($5==""?"—":$5), ($6==""?"—":$6)
}' >> PASSPORT/tmp/partitions.tmp  #awk - фильтр, отбрасываем сами диски и др устр-ва
if [ ! -s PASSPORT/tmp/partitions.tmp ]; then echo "Разделы не найдены" > PASSPORT/tmp/partitions.tmp; fi

# Файловые системы
> PASSPORT/tmp/filesystems.tmp
# df - отображение используемого дискового пространства; -x - исключаем след. ФС: виртуальные, специфичные для контейнеров/snap
LC_ALL=C df -hT -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | tail -n +2 | while read -r fs type size used avail use_pct mount; do
    uuid=$(LC_ALL=C blkid -s UUID -o value "$fs" 2>/dev/null)
    label=$(LC_ALL=C blkid -s LABEL -o value "$fs" 2>/dev/null)
    echo "Устройство: $fs | Тип: $type | UUID: ${uuid:-"—"} | Метка: ${label:-"—"} | Размер: $size | Занято: $used | Использование: $use_pct" >> PASSPORT/tmp/filesystems.tmp
done
if [ ! -s PASSPORT/tmp/filesystems.tmp ]; then echo "Файловые системы не найдены" > PASSPORT/tmp/filesystems.tmp; fi

# Точки монтирования и сверка с /etc/fstab
> PASSPORT/tmp/mounts.tmp
> PASSPORT/tmp/fstab_check.tmp

# Смонтированные дисковые ФС
# findmnt - вывод списка смонтированных ФС; в grep отсекаем виртуальные ФС
LC_ALL=C findmnt -n -o SOURCE,TARGET,FSTYPE,OPTIONS | grep -v '^tmpfs\|^devtmpfs\|^sysfs\|^proc\|^securityfs\|^cgroup' | \
awk '{printf "Источник: %s | Точка: %s | Тип: %s | Опции: %s\n", $1, $2, $3, $4}' > PASSPORT/tmp/mounts.tmp

# Проверка /etc/fstab на несмонтированные записи; $2 != "none" - проверяем, что точка монтирования не none (swap-раздел); grep: -q код выхода 0, если найдено, 1 - если не найдено; -х полное совпадение строки
LC_ALL=C awk '!/^#/ && !/^[[:space:]]*$/ && $2 != "none" {print $2}' /etc/fstab | while read -r mount_point; do
    if ! LC_ALL=C findmnt -n -o TARGET | grep -qx "$mount_point"; then
        echo "Не смонтировано (запись в fstab для точки): $mount_point" >> PASSPORT/tmp/fstab_check.tmp
    fi
done
if [ ! -s PASSPORT/tmp/fstab_check.tmp ]; then 
    echo "Все записи из /etc/fstab успешно смонтированы или отсутствуют" > PASSPORT/tmp/fstab_check.tmp
fi

# LVM
> PASSPORT/tmp/lvm.tmp
if command -v pvs >/dev/null 2>&1; then
    # Проверяем, есть ли хоть один PV, чтобы отличить "утилиты есть, но LVM не используется" от "LVM настроен"
    if LC_ALL=C pvs --noheadings 2>/dev/null | grep -q .; then
        echo "--- Физические тома (PV) ---" >> PASSPORT/tmp/lvm.tmp
        LC_ALL=C pvs -o pv_name,vg_name,pv_size,pv_free --noheadings --separator ' | ' >> PASSPORT/tmp/lvm.tmp
        echo "--- Группы томов (VG) ---" >> PASSPORT/tmp/lvm.tmp
        LC_ALL=C vgs -o vg_name,pv_count,lv_count,vg_size,vg_free --noheadings --separator ' | ' >> PASSPORT/tmp/lvm.tmp
        echo "--- Логические тома (LV) ---" >> PASSPORT/tmp/lvm.tmp
        LC_ALL=C lvs -a -o lv_name,vg_name,lv_size,lv_attr,copy_percent,devices --noheadings --separator ' | ' >> PASSPORT/tmp/lvm.tmp
    else
        echo "LVM не используется (утилиты установлены, но томов нет)" >> PASSPORT/tmp/lvm.tmp
    fi
else
    echo "LVM не используется (утилиты LVM не установлены)" >> PASSPORT/tmp/lvm.tmp
fi



cat > "$name".txt << EOF
===========ДИАГНОСТИЧЕСКИЙ ОТЧЕТ О СИСТЕМЕ (v3) ===============

=== Информация о хосте ===
Дата формирования: $(cat PASSPORT/tmp/date.tmp)
Имя хоста: $(cat PASSPORT/tmp/hostname.tmp)

=== Информация о пользователях ===
Пользователь, запустивший скрипт: $(cat PASSPORT/tmp/whoami.tmp)
Залогиненные пользователи: $(cat PASSPORT/tmp/who.tmp)

=== Информация о текущем каталоге ===
Текущий каталог: $(cat PASSPORT/tmp/pwd.tmp)
Содержимое каталога: $(cat PASSPORT/tmp/ls.tmp)

=== Информация о ядре и системе ===
Версия ядра: $(cat PASSPORT/tmp/uname.tmp)
Разрядность системы: $(cat PASSPORT/tmp/arch.tmp)

=== Версия ОС ===
$( grep -E "^(PRETTY_NAME|NAME|VERSION)=" PASSPORT/tmp/os.tmp | sed 's/"//g')

=== Информация о процессоре ===
Модель процессора: $(grep "Model name" PASSPORT/tmp/lscpu.tmp | sed 's/Model name: *//')
Частота CPU (MHz): $(grep "CPU MHz" PASSPORT/tmp/lscpu.tmp | head -1 | sed 's/CPU MHz: *//')
Количество логических ядер: $(grep "CPU(s):" PASSPORT/tmp/lscpu.tmp | head -1 | sed 's/CPU(s): *//')

=== Кэш процессора ===
$( grep -E "L1d cache|L1i cache|L2 cache|L3 cache" PASSPORT/tmp/lscpu.tmp)

=== Оперативная память ===
$( grep -E "Total online memory|Memory block size" PASSPORT/tmp/lsmem.tmp | head -2)

=== Материнская плата ===
$( grep -E "Manufacturer|Product Name|Version|Serial Number" PASSPORT/tmp/baseboard.tmp)

=== BIOS ===
$( grep -E "Vendor|Version|Release Date" PASSPORT/tmp/bios.tmp)

=== Устройства PCI ===
$(cat PASSPORT/tmp/lspci.tmp)

=========================================================
EOF

write_section "Пользователи (root и обычные, UID >= 1000)" PASSPORT/tmp/users.tmp
write_section "Параметры sshd (эффективные значения)" PASSPORT/tmp/sshd.tmp
write_section "Топ-5 процессов по потреблению памяти (%MEM)" PASSPORT/tmp/top5.tmp
write_section "Подозрительные учётные записи" PASSPORT/tmp/suspicious.tmp
write_section "Файлы с установленным битом SUID в /usr/bin и /usr/sbin" PASSPORT/tmp/suid.tmp
write_section "Диски" PASSPORT/tmp/disks.tmp
write_section "Разделы" PASSPORT/tmp/partitions.tmp
write_section "Файловые системы" PASSPORT/tmp/filesystems.tmp
write_section "Точки монтирования" PASSPORT/tmp/mounts.tmp
write_section "Проверка /etc/fstab (несмонтированные записи)" PASSPORT/tmp/fstab_check.tmp
write_section "LVM (Logical Volume Manager)" PASSPORT/tmp/lvm.tmp

log_run
clean_up

echo "Отчёт успешно сформирован: PASSPORT/$name.txt"

