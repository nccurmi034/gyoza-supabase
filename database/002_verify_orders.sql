-- =============================================================================
-- 002_verify_orders.sql — 煎福鍋貼 · 001_create_orders.sql 執行後的查核與下單／查單測試
--
-- 執行方式：Supabase Dashboard → SQL Editor 貼上整份後執行（請用預設的 postgres 身分）。
--           先執行 001 與 supabase/seed.sql，再執行本檔。
-- 結果：最後會出現一張「檢查結果」表，每一列都應該是「✅ 通過」。
--
-- 安全性：
--   A 區只讀取系統目錄與資料表，不寫入任何資料。
--   B 區所有寫入都在 DO 區塊的子交易中進行，結束時一定會主動拋出例外回滾，
--     測試訂單、明細、狀態紀錄與流水號計數都不會留下。
--   C 區再查一次，確認沒有留下測試資料、流水號沒有被推進。
--   本檔不刪除、不清空任何既有資料。結果暫存在本次連線的 TEMP 表，連線結束自動消失。
-- =============================================================================

-- 本次執行的編號，用來只顯示這一次的結果
select set_config('verify.run_id', gen_random_uuid()::text, false);

-- 記下執行前的狀態，C 區用來比對
select set_config('verify.orders_before', (select count(*) from public.orders)::text, false);
select set_config('verify.seq_before',
       coalesce((select last_seq from public.order_counters
                  where day = (now() at time zone 'Asia/Taipei')::date)::text, '0'), false);

create temp table if not exists verify_results (
  no       integer generated always as identity,
  run_id   text    not null default current_setting('verify.run_id'),
  section  text    not null,
  item     text    not null,
  pass     boolean not null,
  detail   text
);

-- =============================================================================
-- A. 結構、權限與種子資料查核（唯讀）
-- =============================================================================

-- A1 資料表存在
insert into pg_temp.verify_results (section, item, pass, detail)
select 'A 結構', 'A1 資料表存在：' || t.name,
       to_regclass(t.name) is not null,
       coalesce(to_regclass(t.name)::text, '找不到')
from (values ('public.stores'), ('public.products'), ('public.orders'), ('public.order_items'),
             ('public.order_status_log'), ('public.order_counters'), ('public.staff_members')) as t(name);

-- A2 RLS 已啟用
insert into pg_temp.verify_results (section, item, pass, detail)
select 'A 結構', 'A2 已啟用 RLS：' || t.name,
       coalesce(c.relrowsecurity, false),
       case when c.relrowsecurity then '已啟用' else '未啟用或資料表不存在' end
from (values ('public.stores'), ('public.products'), ('public.orders'), ('public.order_items'),
             ('public.order_status_log'), ('public.order_counters'), ('public.staff_members')) as t(name)
left join pg_class c on c.oid = to_regclass(t.name);

-- A3 只有門市、商品有「讀取上架資料」的 policy；訂單相關資料表沒有任何 policy
insert into pg_temp.verify_results (section, item, pass, detail)
select 'A 權限', 'A3 只有 stores／products 各一條唯讀 policy，訂單相關資料表沒有 policy',
       count(*) = 2
         and bool_and(tablename in ('stores', 'products') and cmd = 'SELECT'),
       coalesce(string_agg(tablename || '.' || policyname || '（' || cmd || '）', '、' order by tablename), '無')
from pg_policies
where schemaname = 'public'
  and tablename in ('stores', 'products', 'orders', 'order_items', 'order_status_log', 'order_counters', 'staff_members');

-- A4 資料表權限矩陣：anon／authenticated 只能讀門市與商品；service_role 只有後端需要的，且沒有 DELETE
insert into pg_temp.verify_results (section, item, pass, detail)
with objs(obj, pub_s, s, i, u) as (values
  -- 資料表                    訪客可讀  service_role: SELECT INSERT UPDATE
  ('public.stores',             true,   true,  true,  true),
  ('public.products',           true,   true,  true,  true),
  ('public.orders',             false,  true,  true,  true),
  ('public.order_items',        false,  true,  true,  false),
  ('public.order_status_log',   false,  true,  false, false),
  ('public.order_counters',     false,  true,  true,  true),
  ('public.staff_members',      false,  true,  false, false)
),
roles(role) as (values ('anon'), ('authenticated'), ('service_role')),
privs(priv) as (values ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE')),
m as (
  select r.role, o.obj, p.priv,
         case when r.role = 'service_role' then
                case p.priv when 'SELECT' then o.s when 'INSERT' then o.i when 'UPDATE' then o.u else false end
              else p.priv = 'SELECT' and o.pub_s end   as expected,
         has_table_privilege(r.role, o.obj, p.priv)    as actual
  from roles r cross join objs o cross join privs p
)
select 'A 權限', 'A4 ' || role || ' 的資料表權限符合設計',
       bool_and(actual = expected),
       coalesce(string_agg(format('%s %s 預期%s實際%s', obj, priv,
                                  case when expected then '有' else '無' end,
                                  case when actual   then '有' else '無' end), '；')
                  filter (where actual <> expected), '全部符合')
from m
group by role
order by case role when 'anon' then 1 when 'authenticated' then 2 else 3 end;

-- A5 資料庫函式只有 service_role 能執行（Edge Function 用的就是 service_role）
insert into pg_temp.verify_results (section, item, pass, detail)
select 'A 權限', 'A5 ' || f.role || ' 的函式執行權限符合設計',
       bool_and(has_function_privilege(f.role, f.sig, 'EXECUTE') = (f.role = 'service_role')),
       coalesce(string_agg(f.sig || (case when has_function_privilege(f.role, f.sig, 'EXECUTE') then ' 可執行' else ' 不可執行' end), '；')
                  filter (where has_function_privilege(f.role, f.sig, 'EXECUTE') <> (f.role = 'service_role')), '全部符合')
from (
  select r.role, s.sig
  from (values ('anon'), ('authenticated'), ('service_role')) r(role)
  cross join (values ('public.create_order(jsonb)'), ('public.track_order(text)'),
                     ('public.update_order_status(text,text,uuid)'), ('public.next_order_no()'),
                     ('public.calc_fee(text,integer)'), ('public.is_staff(uuid)')) s(sig)
) f
group by f.role
order by case f.role when 'anon' then 1 when 'authenticated' then 2 else 3 end;

-- A6 觸發器存在
insert into pg_temp.verify_results (section, item, pass, detail)
select 'A 結構', 'A6 orders 的 3 個觸發器存在（updated_at、新增／改狀態紀錄）',
       count(*) = 3, coalesce(string_agg(tgname, '、' order by tgname), '無')
from pg_trigger
where tgrelid = to_regclass('public.orders')
  and not tgisinternal
  and tgname in ('orders_set_updated_at', 'orders_log_status_ins', 'orders_log_status_upd');

-- A7 種子資料已匯入（supabase/seed.sql）
insert into pg_temp.verify_results (section, item, pass, detail)
select 'A 資料', 'A7 三間門市已匯入且營業中',
       count(*) = 3, coalesce(string_agg(id || ' ' || name, '、' order by sort_order), '無')
from public.stores
where id in ('flag', 'xinyi', 'taichung') and is_active;

insert into pg_temp.verify_results (section, item, pass, detail)
select 'A 資料', 'A8 網站菜單的 19 項商品都已匯入且上架',
       count(*) = 19, '找到 ' || count(*) || ' 項'
from public.products
where is_active
  and id in ('s1','s2','s3','s4','d1','d2','d3','d4','p1','p2','p3','p4','k1','k2','k3','k4','g1','g2','g3');

-- =============================================================================
-- B. 下單、查單、改狀態測試（呼叫 Edge Function 使用的同一組資料庫函式；整段最後一定回滾）
-- =============================================================================
do $verify$
declare
  res       jsonb := '[]'::jsonb;
  v_today   text  := to_char((now() at time zone 'Asia/Taipei')::date, 'YYMMDD');
  r1        jsonb;
  r2        jsonb;
  t         jsonb;
  o1        public.orders%rowtype;
  v_int     integer;
  v_text    text;
  v_before  integer;
begin
  begin
    -- ---------- 以 Edge Function 使用的 service_role 身分測試 ----------
    set local role service_role;

    -- B1 外帶下單：招牌豬肉鍋貼 ×2、酸辣湯 ×1，網站送來的 price 應被忽略
    r1 := public.create_order(jsonb_build_object(
            'mode', 'take', 'name', '驗證顧客', 'phone', '0900000000', 'store_id', 'flag',
            'note', '002 自動測試資料，會回滾',
            'items', jsonb_build_array(jsonb_build_object('id', 's1', 'qty', 2, 'price', 1),
                                       jsonb_build_object('id', 'p1', 'qty', 1))));
    res := res || jsonb_build_object('item', 'B1 create_order 外帶下單成功',
                                     'pass', coalesce((r1->>'ok')::boolean, false), 'detail', r1::text);

    res := res || jsonb_build_object('item', 'B2 訂單編號由後端產生（JF + 台北日期 ' || v_today || ' + 流水號）',
                                     'pass', coalesce(r1->>'order_no' ~ ('^JF' || v_today || '-[0-9]{3,}$'), false),
                                     'detail', coalesce(r1->>'order_no', '—'));

    res := res || jsonb_build_object('item', 'B3 金額以商品表重算，不採用網站送來的價格（85×2＋55＝225）',
                                     'pass', coalesce((r1->>'total')::int = 225, false),
                                     'detail', '回傳總額 ' || coalesce(r1->>'total', '—'));

    select * into o1 from public.orders where order_no = r1->>'order_no';
    res := res || jsonb_build_object('item', 'B4 訂單主檔：狀態 new、外帶、門市 flag、小計＋費用＝總額',
                                     'pass', coalesce(o1.status = 'new' and o1.fulfillment_type = 'take' and o1.store_id = 'flag'
                                                      and o1.subtotal = 225 and o1.fee = 0 and o1.total = 225, false),
                                     'detail', format('%s｜%s｜%s｜%s＋%s＝%s', o1.status, o1.fulfillment_type, o1.store_id,
                                                      o1.subtotal, o1.fee, o1.total));

    select count(*), sum(line_total) into v_int, v_before from public.order_items where order_id = o1.id;
    res := res || jsonb_build_object('item', 'B5 多品項：明細兩列，明細加總等於小計',
                                     'pass', coalesce(v_int = 2 and v_before = o1.subtotal, false),
                                     'detail', v_int || ' 列，加總 ' || coalesce(v_before::text, '—'));

    select string_agg(coalesce(from_status, '（無）') || '→' || to_status, '、' order by id) into v_text
    from public.order_status_log where order_id = o1.id;
    res := res || jsonb_build_object('item', 'B6 下單時自動寫入狀態紀錄',
                                     'pass', coalesce(v_text = '（無）→new', false), 'detail', coalesce(v_text, '無紀錄'));

    -- B7 費用規則：內用 10%（四捨五入）
    r2 := public.create_order(jsonb_build_object('mode', 'dine', 'name', '驗證顧客', 'phone', '0900000000',
            'store_id', 'xinyi', 'items', jsonb_build_array(jsonb_build_object('id', 's1', 'qty', 1))));
    res := res || jsonb_build_object('item', 'B7 內用收 10% 服務費（85 → 85＋9＝94）',
                                     'pass', coalesce((r2->>'total')::int = 94, false), 'detail', '總額 ' || coalesce(r2->>'total', r2::text));

    res := res || jsonb_build_object('item', 'B8 同一天下一張單流水號 +1',
                                     'pass', coalesce(split_part(r2->>'order_no', '-', 2)::int = split_part(r1->>'order_no', '-', 2)::int + 1, false),
                                     'detail', coalesce(r1->>'order_no', '—') || ' → ' || coalesce(r2->>'order_no', '—') || '（測試時剛好有人下單可能跳號）');

    -- B9 費用規則：宅配未滿 1000 收運費 150
    r2 := public.create_order(jsonb_build_object('mode', 'ship', 'name', '驗證顧客', 'phone', '0900000000',
            'address', '台北市驗證路 1 號', 'items', jsonb_build_array(jsonb_build_object('id', 'g1', 'qty', 1))));
    res := res || jsonb_build_object('item', 'B9 宅配未滿 1000 收運費 150（680 → 830），且不記門市',
                                     'pass', coalesce((r2->>'total')::int = 830
                                                      and (select store_id is null from public.orders where order_no = r2->>'order_no'), false),
                                     'detail', '總額 ' || coalesce(r2->>'total', r2::text));

    -- B10 費用規則：宅配滿 1000 免運
    r2 := public.create_order(jsonb_build_object('mode', 'ship', 'name', '驗證顧客', 'phone', '0900000000',
            'address', '台北市驗證路 1 號', 'items', jsonb_build_array(jsonb_build_object('id', 'g2', 'qty', 2))));
    res := res || jsonb_build_object('item', 'B10 宅配滿 1000 免運（820×2＝1640）',
                                     'pass', coalesce((r2->>'total')::int = 1640, false), 'detail', '總額 ' || coalesce(r2->>'total', r2::text));

    -- B11 同一商品出現兩次會合併成一列
    r2 := public.create_order(jsonb_build_object('mode', 'take', 'name', '驗證顧客', 'phone', '0900000000', 'store_id', 'flag',
            'items', jsonb_build_array(jsonb_build_object('id', 's2', 'qty', 1), jsonb_build_object('id', 's2', 'qty', 2))));
    select count(*), max(quantity) into v_int, v_before
    from public.order_items i join public.orders o on o.id = i.order_id where o.order_no = r2->>'order_no';
    res := res || jsonb_build_object('item', 'B11 同一商品重複出現時合併成一列（數量 3）',
                                     'pass', coalesce(v_int = 1 and v_before = 3, false),
                                     'detail', coalesce(v_int, 0) || ' 列，數量 ' || coalesce(v_before::text, '—'));

    -- B12 機器人陷阱欄位：靜默略過，不寫入
    select count(*) into v_before from public.orders;
    r2 := public.create_order(jsonb_build_object('mode', 'take', 'name', '驗證顧客', 'phone', '0900000000', 'store_id', 'flag',
            'hp', 'bot', 'items', jsonb_build_array(jsonb_build_object('id', 's1', 'qty', 1))));
    select count(*) into v_int from public.orders;
    res := res || jsonb_build_object('item', 'B12 填了 honeypot 欄位的機器人請求不會建立訂單',
                                     'pass', coalesce(r2->>'order_no' = 'JF-IGNORED' and v_int = v_before, false),
                                     'detail', coalesce(r2->>'order_no', '—') || '｜訂單數 ' || v_before || ' → ' || v_int);

    -- B13–B18 錯誤輸入：都應回傳 ok=false 與對應訊息
    select jsonb_agg(jsonb_build_object(
             'item', x.item,
             'pass', coalesce((x.r->>'ok')::boolean = false and x.r->>'error' = x.expect, false),
             'detail', coalesce(x.r->>'error', x.r::text)) order by x.n)
      into t
    from (
      select 1 as n, 'B13 手機格式錯誤被拒絕' as item, '手機號碼格式不正確' as expect,
             public.create_order('{"mode":"take","name":"驗證顧客","phone":"12345","store_id":"flag","items":[{"id":"s1","qty":1}]}') as r
      union all
      select 2, 'B14 宅配沒有地址被拒絕', '宅配需填寫地址',
             public.create_order('{"mode":"ship","name":"驗證顧客","phone":"0900000000","items":[{"id":"s1","qty":1}]}')
      union all
      select 3, 'B15 內用／外帶沒選門市被拒絕', '請選擇取餐門市',
             public.create_order('{"mode":"dine","name":"驗證顧客","phone":"0900000000","items":[{"id":"s1","qty":1}]}')
      union all
      select 4, 'B16 不存在的商品被拒絕', '部分商品已下架或不存在',
             public.create_order('{"mode":"take","name":"驗證顧客","phone":"0900000000","store_id":"flag","items":[{"id":"verify-none","qty":1}]}')
      union all
      select 5, 'B17 單品數量超過 50 被拒絕', '商品數量不正確',
             public.create_order('{"mode":"take","name":"驗證顧客","phone":"0900000000","store_id":"flag","items":[{"id":"s1","qty":51}]}')
      union all
      select 6, 'B18 沒填姓名被拒絕', '請填寫姓名',
             public.create_order('{"mode":"take","name":"  ","phone":"0900000000","store_id":"flag","items":[{"id":"s1","qty":1}]}')
    ) x;
    res := res || t;

    -- B19 查單：只憑編號，回傳品項／金額／狀態，不含個資
    t := public.track_order(lower(r1->>'order_no'));
    res := res || jsonb_build_object('item', 'B19 track_order 查得到訂單（小寫編號也可以），只回品項、金額、狀態',
                                     'pass', coalesce((t->>'ok')::boolean and t->>'status' = 'new' and (t->>'total')::int = 225
                                                      and jsonb_array_length(t->'items') = 2
                                                      and not (t ? 'customer_name') and not (t ? 'customer_phone'), false),
                                     'detail', coalesce(t->>'order_no', '—') || '｜' || coalesce(t->>'status', '—') || '｜' ||
                                               coalesce(jsonb_array_length(t->'items')::text, '—') || ' 項｜' || coalesce(t->>'total', '—'));

    t := public.track_order('JF000101-999');
    res := res || jsonb_build_object('item', 'B20 查不存在的編號回傳「查無此訂單」',
                                     'pass', coalesce(t->>'error' = '查無此訂單', false), 'detail', coalesce(t->>'error', t::text));

    t := public.track_order('ABC123');
    res := res || jsonb_build_object('item', 'B21 編號格式錯誤被拒絕',
                                     'pass', coalesce((t->>'ok')::boolean = false and t->>'error' like '訂單編號格式不正確%', false),
                                     'detail', coalesce(t->>'error', t::text));

    -- B22 改狀態（等同在 Table Editor 改 status）：自動寫入狀態紀錄，查單反映新狀態
    update public.orders set status = 'preparing' where id = o1.id;
    select string_agg(coalesce(from_status, '（無）') || '→' || to_status, '、' order by id) into v_text
    from public.order_status_log where order_id = o1.id;
    t := public.track_order(r1->>'order_no');
    res := res || jsonb_build_object('item', 'B22 改成 preparing 後自動寫入狀態紀錄，查單也看到新狀態',
                                     'pass', coalesce(v_text = '（無）→new、new→preparing' and t->>'status' = 'preparing', false),
                                     'detail', coalesce(v_text, '無紀錄') || '｜查單：' || coalesce(t->>'status', '—'));

    -- B23 不在 6 種之內的狀態被拒絕（資料庫 CHECK）
    begin
      update public.orders set status = 'shipped' where id = o1.id;
      res := res || jsonb_build_object('item', 'B23 不在 6 種之內的狀態被拒絕', 'pass', false, 'detail', '未被拒絕');
    exception when others then
      res := res || jsonb_build_object('item', 'B23 不在 6 種之內的狀態被拒絕', 'pass', sqlstate = '23514', 'detail', sqlstate || ' ' || sqlerrm);
    end;

    -- B24 總額不等於小計＋費用被拒絕（資料庫 CHECK）
    begin
      update public.orders set total = total + 1 where id = o1.id;
      res := res || jsonb_build_object('item', 'B24 總額不等於小計＋費用被拒絕', 'pass', false, 'detail', '未被拒絕');
    exception when others then
      res := res || jsonb_build_object('item', 'B24 總額不等於小計＋費用被拒絕', 'pass', sqlstate = '23514', 'detail', sqlstate || ' ' || sqlerrm);
    end;

    -- B25 非店員不能透過 update_order_status 改狀態
    t := public.update_order_status(r1->>'order_no', 'done', gen_random_uuid());
    res := res || jsonb_build_object('item', 'B25 非店員呼叫 update_order_status 被拒絕',
                                     'pass', coalesce(t->>'code' = 'AUTH', false), 'detail', coalesce(t->>'error', t::text));

    -- B26 service_role 也不能刪除訂單（沒有 DELETE 權限）
    begin
      delete from public.orders where id = o1.id;
      res := res || jsonb_build_object('item', 'B26 service_role 不能刪除訂單', 'pass', false, 'detail', '可以刪除');
    exception when others then
      res := res || jsonb_build_object('item', 'B26 service_role 不能刪除訂單', 'pass', sqlstate = '42501', 'detail', sqlstate || ' ' || sqlerrm);
    end;

    -- ---------- 以訪客（anon，也就是網站上的 anon key）身分測試 ----------
    reset role;
    set local role anon;

    begin
      perform 1 from public.orders limit 1;
      res := res || jsonb_build_object('item', 'B27 anon 不能讀取訂單', 'pass', false, 'detail', '可以讀取');
    exception when others then
      res := res || jsonb_build_object('item', 'B27 anon 不能讀取訂單', 'pass', sqlstate = '42501', 'detail', sqlstate || ' ' || sqlerrm);
    end;

    begin
      perform public.create_order('{"mode":"take","name":"驗證訪客","phone":"0900000000","store_id":"flag","items":[{"id":"s1","qty":1}]}');
      res := res || jsonb_build_object('item', 'B28 anon 不能直接呼叫 create_order（必須經過 Edge Function）', 'pass', false, 'detail', '可以呼叫');
    exception when others then
      res := res || jsonb_build_object('item', 'B28 anon 不能直接呼叫 create_order（必須經過 Edge Function）', 'pass', sqlstate = '42501', 'detail', sqlstate || ' ' || sqlerrm);
    end;

    begin
      select count(*) into v_int from public.products;
      res := res || jsonb_build_object('item', 'B29 anon 可以讀取上架商品（網站菜單用）', 'pass', v_int >= 19, 'detail', '看得到 ' || v_int || ' 項');
    exception when others then
      res := res || jsonb_build_object('item', 'B29 anon 可以讀取上架商品（網站菜單用）', 'pass', false, 'detail', sqlstate || ' ' || sqlerrm);
    end;

    reset role;
    set local role authenticated;
    begin
      perform 1 from public.order_items limit 1;
      res := res || jsonb_build_object('item', 'B30 authenticated 不能讀取訂單明細', 'pass', false, 'detail', '可以讀取');
    exception when others then
      res := res || jsonb_build_object('item', 'B30 authenticated 不能讀取訂單明細', 'pass', sqlstate = '42501', 'detail', sqlstate || ' ' || sqlerrm);
    end;
    reset role;

    -- 主動拋出例外 → 以上所有寫入全部回滾
    raise exception 'VERIFY_ROLLBACK';
  exception when others then
    if sqlerrm <> 'VERIFY_ROLLBACK' then
      res := res || jsonb_build_object('item', 'B 測試意外中斷（已回滾）', 'pass', false, 'detail', sqlstate || ' ' || sqlerrm);
    end if;
  end;

  reset role;

  insert into pg_temp.verify_results (section, item, pass, detail)
  select 'B 下單與查單（已回滾）', e->>'item', coalesce((e->>'pass')::boolean, false), e->>'detail'
  from jsonb_array_elements(res) with ordinality as x(e, n)
  order by n;
end
$verify$;

-- =============================================================================
-- C. 回滾確認：測試資料都不存在
-- =============================================================================
insert into pg_temp.verify_results (section, item, pass, detail)
select 'C 回滾確認', 'C1 沒有留下測試訂單', count(*) = 0, '筆數：' || count(*)
from public.orders where customer_name = '驗證顧客';

insert into pg_temp.verify_results (section, item, pass, detail)
select 'C 回滾確認', 'C2 訂單總數與執行前相同',
       count(*) = current_setting('verify.orders_before')::int,
       '執行前 ' || current_setting('verify.orders_before') || '／現在 ' || count(*)
from public.orders;

insert into pg_temp.verify_results (section, item, pass, detail)
select 'C 回滾確認', 'C3 今天的訂單流水號沒有被推進',
       coalesce((select last_seq from public.order_counters
                  where day = (now() at time zone 'Asia/Taipei')::date), 0) = current_setting('verify.seq_before')::int,
       '執行前 ' || current_setting('verify.seq_before') || '／現在 ' ||
       coalesce((select last_seq from public.order_counters
                  where day = (now() at time zone 'Asia/Taipei')::date), 0);

-- =============================================================================
-- 檢查結果
-- =============================================================================
select no                                          as "序號",
       section                                     as "區段",
       item                                        as "檢查項目",
       case when pass then '✅ 通過' else '❌ 失敗' end as "結果",
       detail                                      as "說明"
from pg_temp.verify_results
where run_id = current_setting('verify.run_id')
order by no;
